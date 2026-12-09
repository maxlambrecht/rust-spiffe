#![expect(missing_docs, reason = "integration test")]
#![allow(unused_crate_dependencies, reason = "used in the library target")]

#[cfg(feature = "x509")]
#[expect(
    clippy::tests_outside_test_module,
    reason = "https://github.com/rust-lang/rust-clippy/issues/11024"
)]
mod x509_svid_tests {
    use std::str::FromStr as _;

    use spiffe::{SpiffeId, X509Svid, X509SvidError};

    use spiffe::cert::error::{CertificateError, PrivateKeyError};

    #[test]
    fn test_x509_svid_parse_from_der_chain() {
        let certs_bytes: &[u8] = include_bytes!("testdata/svid/x509/1-svid-chain.der");
        let key_bytes: &[u8] = include_bytes!("testdata/svid/x509/1-key.der");

        let x509_svid = X509Svid::parse_from_der(certs_bytes, key_bytes).unwrap();

        assert_eq!(
            x509_svid.spiffe_id(),
            &SpiffeId::from_str("spiffe://example.org/service").unwrap()
        );

        assert_eq!(x509_svid.cert_chain().len(), 2);
        assert_eq!(x509_svid.private_key().as_ref(), key_bytes);
    }

    #[test]
    fn test_x509_svid_rejects_empty_der_chain() {
        let key_bytes: &[u8] = include_bytes!("testdata/svid/x509/1-key.der");

        let result = X509Svid::parse_from_der(&[], key_bytes);

        assert!(matches!(result.unwrap_err(), X509SvidError::EmptyChain));
    }

    #[test]
    fn test_x509_svid_with_hint_rejects_empty_der_chain() {
        let key_bytes: &[u8] = include_bytes!("testdata/svid/x509/1-key.der");

        let result = X509Svid::parse_from_der_with_hint(&[], key_bytes, Some("test-hint".into()));

        assert!(matches!(result.unwrap_err(), X509SvidError::EmptyChain));
    }

    #[test]
    fn test_x509_svid_parse_from_single_der() {
        // the cert has a DNS, besides the URI SAN.
        let cert_bytes: &[u8] = include_bytes!("testdata/svid/x509/svid-with-dns.der");
        let key_bytes: &[u8] = include_bytes!("testdata/svid/x509/svid-with-dns-key.der");

        let x509_svid = X509Svid::parse_from_der(cert_bytes, key_bytes).unwrap();

        assert_eq!(
            x509_svid.spiffe_id(),
            &SpiffeId::from_str("spiffe://example.org/service").unwrap()
        );

        assert_eq!(x509_svid.cert_chain().len(), 1);
        assert_eq!(x509_svid.leaf().as_ref(), cert_bytes);
        assert_eq!(x509_svid.private_key().as_ref(), key_bytes);
    }

    #[test]
    fn test_x509_svid_leaf_and_chain_preserve_ordering() {
        let certs_bytes: &[u8] = include_bytes!("testdata/svid/x509/1-svid-chain.der");
        let key_bytes: &[u8] = include_bytes!("testdata/svid/x509/1-key.der");
        let expected_chain = split_der_chain(certs_bytes);

        let x509_svid = X509Svid::parse_from_der(certs_bytes, key_bytes).unwrap();

        assert_eq!(
            x509_svid.leaf().as_ref(),
            expected_chain.first().unwrap().as_slice()
        );
        assert_eq!(x509_svid.cert_chain().len(), expected_chain.len());
        for (actual, expected) in x509_svid.cert_chain().iter().zip(expected_chain.iter()) {
            assert_eq!(actual.as_ref(), expected.as_slice());
        }
    }

    #[test]
    fn test_x509_svid_parse_from_der_corrupted_cert() {
        let certs_bytes: &[u8] = include_bytes!("testdata/svid/x509/corrupted");
        let key_bytes: &[u8] = include_bytes!("testdata/svid/x509/1-key.der");

        let result = X509Svid::parse_from_der(certs_bytes, key_bytes);

        let X509SvidError::Certificate(CertificateError::ParseX509Certificate(error)) =
            result.unwrap_err()
        else {
            panic!("corrupted certificate should return an X.509 parse error");
        };

        assert_forwards_without_repeating(&error);
    }

    /// Security test: `Certificate::try_from` must reject DER bytes that contain
    /// trailing garbage after a valid certificate.  Before the fix,
    /// `parse_der_encoded_bytes_as_x509_certificate` silently discarded the
    /// remaining bytes, allowing `as_bytes()` to return more data than the
    /// actual DER certificate.
    #[test]
    fn test_certificate_rejects_trailing_bytes() {
        use spiffe::cert::Certificate;

        // Use a known single-certificate DER file.
        let valid_cert: &[u8] = include_bytes!("testdata/svid/x509/svid-with-dns.der");

        // Sanity: the valid single certificate should be accepted.
        Certificate::try_from(valid_cert).expect("valid single cert should parse");

        // Append garbage bytes after the valid certificate.
        let mut with_trailing = valid_cert.to_vec();
        with_trailing.extend_from_slice(b"\x00\x01\x02\x03");

        let result = Certificate::try_from(with_trailing);
        assert!(
            matches!(result, Err(CertificateError::ParseX509Certificate(..))),
            "should reject certificate bytes with trailing garbage"
        );
    }

    /// The parts of a certificate outside the signed TBS must be exactly the
    /// three DER members, with the outer `signatureAlgorithm` equal to the TBS
    /// `signature` field. x509-parser discards bytes after `signatureValue`
    /// and after the algorithm parameters, does not compare the two algorithm
    /// identifiers, and reads non-minimal lengths, so each entry point must
    /// reject these itself. The signature still covers the unchanged TBS.
    #[test]
    fn rejects_unsigned_bytes_in_a_certificate() {
        use spiffe::cert::{spiffe_id_from_der, Certificate};
        use spiffe::{TrustDomain, X509Bundle, X509BundleError};

        let key: &[u8] = include_bytes!("testdata/svid/x509/1-key.der");
        let chain = split_der_chain(include_bytes!("testdata/svid/x509/1-svid-chain.der"));
        let [leaf, intermediate] = chain.as_slice() else {
            panic!("expected a leaf and an intermediate");
        };
        let root: &[u8] = include_bytes!("testdata/bundle/x509/cert1.der");
        let trust_domain = TrustDomain::new("example.org").unwrap();
        let is_parse_error =
            |error: &CertificateError| matches!(error, CertificateError::ParseX509Certificate(_));

        // The unchanged inputs, and re-encoded ones, are accepted.
        let controls: [Mutation; 2] = [unchanged, reencoded];
        for mutation in controls {
            Certificate::try_from(mutation(leaf).as_slice()).unwrap();
            X509Svid::parse_from_der(&[mutation(leaf), mutation(intermediate)].concat(), key)
                .unwrap();
            X509Bundle::parse_from_der(trust_domain.clone(), &mutation(root)).unwrap();
        }

        let mutations: [(&str, Mutation); 5] = [
            ("bytes after signatureValue", pad_inside_outer_sequence),
            ("bytes as algorithm parameters", algorithm_with_parameter),
            (
                "bytes after the algorithm parameters",
                algorithm_with_bytes_after_parameters,
            ),
            ("non-minimal outer length", nonminimal_outer_length),
            (
                "non-minimal signatureValue length",
                nonminimal_signature_length,
            ),
        ];
        for (name, mutation) in mutations {
            let mutated_leaf = mutation(leaf);
            let mutated_intermediate = mutation(intermediate);
            let mutated_root = mutation(root);

            for der in [&mutated_leaf, &mutated_intermediate, &mutated_root] {
                let error = Certificate::try_from(der.as_slice()).unwrap_err();
                assert!(is_parse_error(&error), "{name}: {error:?}");
                let error = Certificate::try_from(der.clone()).unwrap_err();
                assert!(is_parse_error(&error), "{name}: {error:?}");
            }
            let error = spiffe_id_from_der(&mutated_leaf).unwrap_err();
            assert!(is_parse_error(&error), "{name}: {error:?}");

            for svid_chain in [
                mutated_leaf.clone(),
                [mutated_leaf.as_slice(), intermediate].concat(),
                [leaf.as_slice(), &mutated_intermediate].concat(),
            ] {
                match X509Svid::parse_from_der(&svid_chain, key) {
                    Err(X509SvidError::Certificate(error)) if is_parse_error(&error) => {}
                    other => panic!("{name}: {other:?}"),
                }
            }

            for bundle in [
                mutated_root.clone(),
                [root, mutated_root.as_slice()].concat(),
            ] {
                match X509Bundle::parse_from_der(trust_domain.clone(), &bundle) {
                    Err(X509BundleError::Certificate(error)) if is_parse_error(&error) => {}
                    other => panic!("{name}: {other:?}"),
                }
            }
            match X509Bundle::from_x509_authorities(
                trust_domain.clone(),
                &[mutated_root.as_slice()],
            ) {
                Err(X509BundleError::Certificate(error)) if is_parse_error(&error) => {}
                other => panic!("{name}: {other:?}"),
            }
        }
    }

    /// Rewrites a DER certificate.
    type Mutation = fn(&[u8]) -> Vec<u8>;

    /// Splits one DER TLV into its tag, its header length and its content.
    #[expect(
        clippy::indexing_slicing,
        reason = "test helper operating on known-valid DER data"
    )]
    fn tlv(der: &[u8]) -> (u8, usize, &[u8]) {
        let (length, header) = if der[1] & 0x80 == 0 {
            (usize::from(der[1]), 2)
        } else {
            let count = usize::from(der[1] & 0x7f);
            let length = der[2..2 + count]
                .iter()
                .fold(0, |length, octet| (length << 8) | usize::from(*octet));
            (length, 2 + count)
        };
        (der[0], header, &der[header..header + length])
    }

    /// Encodes a DER TLV with a minimal length.
    #[expect(clippy::unwrap_used, reason = "test helper; lengths are below 64 KiB")]
    fn encode(tag: u8, content: &[u8]) -> Vec<u8> {
        let length = content.len();
        let header = match length {
            0..0x80 => vec![tag, u8::try_from(length).unwrap()],
            0x80..0x100 => vec![tag, 0x81, u8::try_from(length).unwrap()],
            _ => vec![
                tag,
                0x82,
                u8::try_from(length >> 8).unwrap(),
                u8::try_from(length & 0xff).unwrap(),
            ],
        };
        [header.as_slice(), content].concat()
    }

    /// Returns the three members of a certificate, each as a whole TLV.
    fn members(cert: &[u8]) -> [Vec<u8>; 3] {
        assert_eq!(split_der_chain(cert).len(), 1, "expected one certificate");
        let (_, _, mut content) = tlv(cert);
        [(); 3].map(|()| {
            let (tag, header, value) = tlv(content);
            let (member, rest) = content.split_at(header + value.len());
            assert_ne!(tag, 0);
            content = rest;
            member.to_vec()
        })
    }

    fn unchanged(cert: &[u8]) -> Vec<u8> {
        cert.to_vec()
    }

    /// Re-encodes the outer SEQUENCE from its members, to check the helpers.
    fn reencoded(cert: &[u8]) -> Vec<u8> {
        encode(0x30, &members(cert).concat())
    }

    /// Appends an OCTET STRING after `signatureValue`.
    fn pad_inside_outer_sequence(cert: &[u8]) -> Vec<u8> {
        let [tbs, algorithm, signature] = members(cert);
        encode(
            0x30,
            &[
                tbs,
                algorithm,
                signature,
                b"\x04\x10UNSIGNED-GARBAGE".to_vec(),
            ]
            .concat(),
        )
    }

    /// Replaces the outer `signatureAlgorithm` with `algorithm(oid, parameters)`.
    fn with_algorithm(cert: &[u8], algorithm: impl FnOnce(&[u8], &[u8]) -> Vec<u8>) -> Vec<u8> {
        let [tbs, outer, signature] = members(cert);
        let (_, _, content) = tlv(&outer);
        let (_, header, oid) = tlv(content);
        let (oid, parameters) = content.split_at(header + oid.len());
        let outer = encode(0x30, &algorithm(oid, parameters));
        encode(0x30, &[tbs, outer, signature].concat())
    }

    /// Adds an OCTET STRING to the outer `signatureAlgorithm` (as its parameters,
    /// or after them), which no longer matches the TBS `signature` field.
    fn algorithm_with_parameter(cert: &[u8]) -> Vec<u8> {
        with_algorithm(cert, |oid, parameters| {
            [oid, parameters, b"\x04\x03\xaa\xbb\xcc"].concat()
        })
    }

    /// Adds `NULL` parameters and an OCTET STRING after them.
    fn algorithm_with_bytes_after_parameters(cert: &[u8]) -> Vec<u8> {
        with_algorithm(cert, |oid, parameters| {
            let parameters = if parameters.is_empty() {
                b"\x05\x00".as_slice()
            } else {
                parameters
            };
            [oid, parameters, b"\x04\x03\xaa\xbb\xcc"].concat()
        })
    }

    /// Encodes the outer SEQUENCE length with a leading zero octet.
    #[expect(
        clippy::indexing_slicing,
        reason = "test helper operating on known-valid DER data"
    )]
    fn nonminimal_outer_length(cert: &[u8]) -> Vec<u8> {
        let (_, header, content) = tlv(cert);
        let count = cert[1] & 0x7f;
        assert_eq!(header, 2 + usize::from(count));
        [&[0x30, 0x80 | (count + 1), 0x00], &cert[2..header], content].concat()
    }

    /// Encodes the `signatureValue` length in long form although it is short.
    fn nonminimal_signature_length(cert: &[u8]) -> Vec<u8> {
        let [tbs, algorithm, signature] = members(cert);
        let (tag, header, value) = tlv(&signature);
        assert_eq!(header, 2, "the test signatures are shorter than 128 bytes");
        let length = u8::try_from(value.len()).ok().unwrap_or_default();
        let signature = [&[tag, 0x81, length], value].concat();
        encode(0x30, &[tbs, algorithm, signature].concat())
    }

    #[test]
    fn test_x509_svid_parse_from_der_corrupted_private_key() {
        let certs_bytes: &[u8] = include_bytes!("testdata/svid/x509/1-svid-chain.der");
        let key_bytes: &[u8] = include_bytes!("testdata/svid/x509/corrupted");

        let result = X509Svid::parse_from_der(certs_bytes, key_bytes);

        let X509SvidError::PrivateKey(PrivateKeyError::DecodePkcs8(error)) = result.unwrap_err()
        else {
            panic!("corrupted private key should return a PKCS#8 decode error");
        };

        assert_forwards_without_repeating(&error);
    }

    #[test]
    fn test_x509_svid_parse_from_der_leaf_ca() {
        let certs_bytes = include_bytes!("testdata/svid/x509/wrong-leaf-ca-true.der");
        let key_bytes = include_bytes!("testdata/svid/x509/1-key.der");

        let result = X509Svid::parse_from_der(certs_bytes, key_bytes);

        assert!(matches!(
            result.unwrap_err(),
            X509SvidError::LeafCertificateHasCaFlag
        ));
    }

    #[test]
    fn test_x509_svid_parse_from_der_crl_sign() {
        let certs_bytes = include_bytes!("testdata/svid/x509/wrong-leaf-crl-sign.der");
        let key_bytes = include_bytes!("testdata/svid/x509/1-key.der");

        let result = X509Svid::parse_from_der(certs_bytes, key_bytes);

        assert!(matches!(
            result.unwrap_err(),
            X509SvidError::LeafCertificateHasCrlSign
        ));
    }

    #[test]
    fn test_x509_svid_parse_from_der_key_cert_sign() {
        let certs_bytes = include_bytes!("testdata/svid/x509/wrong-leaf-cert-sign.der");
        let key_bytes = include_bytes!("testdata/svid/x509/1-key.der");

        let result = X509Svid::parse_from_der(certs_bytes, key_bytes);

        assert!(matches!(
            result.unwrap_err(),
            X509SvidError::LeafCertificateHasKeyCertSign
        ));
    }

    #[test]
    fn test_x509_svid_parse_from_der_no_digital_signature() {
        let certs_bytes = include_bytes!("testdata/svid/x509/wrong-leaf-no-digital-signature.der");
        let key_bytes = include_bytes!("testdata/svid/x509/1-key.der");

        let result = X509Svid::parse_from_der(certs_bytes, key_bytes);

        assert!(matches!(
            result.unwrap_err(),
            X509SvidError::LeafCertificateMissingDigitalSignature
        ));
    }

    #[test]
    fn test_x509_svid_parse_from_der_no_spiffe_id() {
        let certs_bytes = include_bytes!("testdata/svid/x509/wrong-leaf-empty-id.der");
        let key_bytes = include_bytes!("testdata/svid/x509/1-key.der");

        let result = X509Svid::parse_from_der(certs_bytes, key_bytes);

        assert!(matches!(
            result.unwrap_err(),
            X509SvidError::Certificate(CertificateError::MissingSpiffeId)
        ));
    }

    #[test]
    fn test_x509_svid_parse_from_der_intermediate_no_ca() {
        let certs_bytes = include_bytes!("testdata/svid/x509/wrong-intermediate-no-ca.der");
        let key_bytes = include_bytes!("testdata/svid/x509/1-key.der");

        let result = X509Svid::parse_from_der(certs_bytes, key_bytes);

        assert!(matches!(
            result.unwrap_err(),
            X509SvidError::SigningCertificateMissingCaFlag
        ));
    }

    #[test]
    fn test_x509_svid_parse_from_der_intermediate_no_key_cert_sign() {
        let certs_bytes =
            include_bytes!("testdata/svid/x509/wrong-intermediate-no-key-cert-sign.der");
        let key_bytes = include_bytes!("testdata/svid/x509/1-key.der");

        let result = X509Svid::parse_from_der(certs_bytes, key_bytes);

        assert!(matches!(
            result.unwrap_err(),
            X509SvidError::SigningCertificateMissingKeyCertSign
        ));
    }

    #[test]
    fn test_x509_svid_is_parseable_as_openssl_x509() {
        let certs_bytes: &[u8] = include_bytes!("testdata/svid/x509/1-svid-chain.der");
        let key_bytes: &[u8] = include_bytes!("testdata/svid/x509/1-key.der");

        let x509_svid = X509Svid::parse_from_der(certs_bytes, key_bytes).unwrap();

        for cert in x509_svid.cert_chain() {
            openssl::x509::X509::from_der(cert.as_ref()).unwrap();
        }
        openssl::pkey::PKey::private_key_from_der(x509_svid.private_key().as_ref()).unwrap();
    }

    /// Regression test for issue #147: X.509-SVID with an empty Subject Name (0-element `RDNSequence`).
    ///
    /// Historically, certificates whose Subject is present but empty triggered ASN.1 decoding
    /// failures in some parsing paths, resulting in errors such as:
    /// `InvalidX509Svid(Certificate(ChainDecode(EmptyBuffer)))`.
    ///
    /// This test ensures that `X509Svid::parse_from_der` continues to accept such certificates
    /// and that the SPIFFE ID and associated key material remain usable.
    #[test]
    fn test_x509_svid_with_empty_subject_name_sequence() {
        let cert_bytes: &[u8] = include_bytes!("testdata/svid/x509/empty-subject-name.der");
        let key_bytes: &[u8] = include_bytes!("testdata/svid/x509/empty-subject-name-key.der");

        let x509_svid = X509Svid::parse_from_der(cert_bytes, key_bytes)
            .expect("issue #147 regression: X509Svid::parse_from_der should succeed");

        assert_eq!(
            x509_svid.cert_chain().len(),
            1,
            "unexpected cert chain length"
        );
        assert_eq!(x509_svid.leaf().as_ref(), cert_bytes, "leaf cert mismatch");

        assert_eq!(
            x509_svid.private_key().as_ref(),
            key_bytes,
            "private key mismatch"
        );

        // SPIFFE ID extraction must work.
        let expected = SpiffeId::from_str("spiffe://example.org/test-empty-subject")
            .expect("test SPIFFE ID must be valid");
        assert_eq!(x509_svid.spiffe_id(), &expected, "SPIFFE ID mismatch");

        // Interop sanity checks
        for cert in x509_svid.cert_chain() {
            openssl::x509::X509::from_der(cert.as_ref())
                .expect("OpenSSL should parse certificate DER");
        }
        openssl::pkey::PKey::private_key_from_der(x509_svid.private_key().as_ref())
            .expect("OpenSSL should parse private key DER");
    }
    /// Security test: Certificate chain length must be bounded to prevent `DoS` attacks.
    ///
    /// This test verifies that `X509Svid::parse_from_der` rejects certificate chains
    /// exceeding `MAX_CERT_CHAIN_LENGTH` (16 certificates), preventing resource exhaustion.
    #[test]
    fn test_certificate_chain_length_limit() {
        use spiffe::cert::error::CertificateError;

        // Build a chain exceeding MAX_CERT_CHAIN_LENGTH by concatenating the test certificate chain.
        let cert_chain: &[u8] = include_bytes!("testdata/svid/x509/1-svid-chain.der");
        let key_bytes: &[u8] = include_bytes!("testdata/svid/x509/1-key.der");

        let mut oversized_chain = Vec::new();
        for _ in 0..9 {
            oversized_chain.extend_from_slice(cert_chain);
        }

        let result = X509Svid::parse_from_der(&oversized_chain, key_bytes);
        assert!(
            matches!(
                result,
                Err(X509SvidError::Certificate(
                    CertificateError::TooManyCertificates { max: 16, .. }
                ))
            ),
            "should reject certificate chain exceeding MAX_CERT_CHAIN_LENGTH"
        );
    }

    // --- Helpers for extension corruption tests ---

    /// DER-encoded OID for `BasicConstraints` (2.5.29.19).
    const OID_BASIC_CONSTRAINTS_DER: &[u8] = b"\x06\x03\x55\x1d\x13";
    /// DER-encoded OID for `KeyUsage` (2.5.29.15).
    const OID_KEY_USAGE_DER: &[u8] = b"\x06\x03\x55\x1d\x0f";

    /// Corrupts the content of an X.509 extension identified by its DER-encoded OID.
    ///
    /// Finds the first occurrence of `oid_der` in `der`, then replaces the associated
    /// OCTET STRING content with invalid bytes. This produces a certificate where the
    /// extension OID is present but the value cannot be parsed.
    #[expect(
        clippy::indexing_slicing,
        clippy::expect_used,
        reason = "test helper operating on known-valid test data with assertions"
    )]
    fn corrupt_extension_value(der: &[u8], oid_der: &[u8]) -> Vec<u8> {
        let mut result = der.to_vec();
        let oid_pos = der
            .windows(oid_der.len())
            .position(|w| w == oid_der)
            .expect("OID not found in DER bytes");

        let mut pos = oid_pos + oid_der.len();

        // Skip optional BOOLEAN (critical flag): tag=0x01, length=0x01, value
        if pos < der.len() && der[pos] == 0x01 {
            pos += 3;
        }

        // Expect OCTET STRING tag (0x04)
        assert_eq!(
            der[pos], 0x04,
            "expected OCTET STRING tag after extension OID"
        );
        pos += 1;

        // Read single-byte length (sufficient for test extension values)
        let content_len = der[pos] as usize;
        pos += 1;

        // Replace content with invalid bytes
        for byte in &mut result[pos..pos + content_len] {
            *byte = 0xFF;
        }

        result
    }

    /// Splits a concatenated DER certificate chain into individual certificates
    /// by parsing the outer SEQUENCE tag and length of each certificate.
    #[expect(
        clippy::indexing_slicing,
        clippy::missing_asserts_for_indexing,
        reason = "test helper operating on known-valid DER data with assertions"
    )]
    fn split_der_chain(chain: &[u8]) -> Vec<Vec<u8>> {
        let mut certs = Vec::new();
        let mut rest = chain;
        while !rest.is_empty() {
            assert_eq!(rest[0], 0x30, "expected SEQUENCE tag");
            let (body_len, header_len) = if rest[1] & 0x80 == 0 {
                (rest[1] as usize, 2)
            } else {
                let num_len_bytes = (rest[1] & 0x7F) as usize;
                let mut len = 0usize;
                for i in 0..num_len_bytes {
                    len = (len << 8) | rest[2 + i] as usize;
                }
                (len, 2 + num_len_bytes)
            };
            let total = header_len + body_len;
            certs.push(rest[..total].to_vec());
            rest = &rest[total..];
        }
        certs
    }

    // Each fixture is one certificate from 1-svid-chain.der with DER NULL
    // appended inside the named extension and enclosing lengths adjusted.
    // Local admission does not verify signatures.
    #[test]
    fn leaf_extension_suffix() {
        use spiffe::cert::{spiffe_id_from_der, Certificate};
        let key = include_bytes!("testdata/svid/x509/1-key.der");
        let chain = include_bytes!("testdata/svid/x509/1-svid-chain.der");
        let leaf = split_der_chain(chain).into_iter().next().unwrap();
        let expected = X509Svid::parse_from_der(&leaf, key).unwrap();
        for der in [
            include_bytes!("testdata/svid/x509/leaf-suffix-bc.der").as_slice(),
            include_bytes!("testdata/svid/x509/leaf-suffix-ku.der").as_slice(),
        ] {
            let cert = Certificate::try_from(der).unwrap();
            assert_eq!(&cert.spiffe_id().unwrap(), expected.spiffe_id());
            assert_eq!(&spiffe_id_from_der(der).unwrap(), expected.spiffe_id());
            assert!(matches!(
                X509Svid::parse_from_der(der, key),
                Err(X509SvidError::Certificate(
                    CertificateError::ParseX509Certificate(_)
                ))
            ));
        }
        let der = include_bytes!("testdata/svid/x509/leaf-suffix-san.der").as_slice();
        let cert = Certificate::try_from(der).unwrap();
        for identity in [cert.spiffe_id(), spiffe_id_from_der(der)] {
            assert!(matches!(
                identity,
                Err(CertificateError::ParseX509Certificate(_))
            ));
        }
        assert!(matches!(
            X509Svid::parse_from_der(der, key),
            Err(X509SvidError::Certificate(
                CertificateError::ParseX509Certificate(_)
            ))
        ));
    }

    #[test]
    fn signing_extension_suffix() {
        let key = include_bytes!("testdata/svid/x509/1-key.der");
        let chain = include_bytes!("testdata/svid/x509/1-svid-chain.der");
        X509Svid::parse_from_der(chain, key).unwrap();
        let leaf = split_der_chain(chain).into_iter().next().unwrap();
        for issuer in [
            include_bytes!("testdata/svid/x509/signing-suffix-bc.der").as_slice(),
            include_bytes!("testdata/svid/x509/signing-suffix-ku.der").as_slice(),
        ] {
            assert!(matches!(
                X509Svid::parse_from_der(&[leaf.as_slice(), issuer].concat(), key),
                Err(X509SvidError::Certificate(
                    CertificateError::ParseX509Certificate(_)
                ))
            ));
        }
    }

    // --- Unparseable extension tests ---
    //
    // These tests verify that certificates with malformed (present but unparseable)
    // BasicConstraints or KeyUsage extensions are rejected with the dedicated
    // `UnparseableExtension` error, preventing validation bypass via malformed
    // extensions.

    #[test]
    fn test_leaf_unparseable_basic_constraints() {
        let cert_bytes: &[u8] = include_bytes!("testdata/svid/x509/svid-with-dns.der");
        let key_bytes: &[u8] = include_bytes!("testdata/svid/x509/svid-with-dns-key.der");

        let corrupted = corrupt_extension_value(cert_bytes, OID_BASIC_CONSTRAINTS_DER);
        let result = X509Svid::parse_from_der(&corrupted, key_bytes);

        assert!(matches!(
            result.unwrap_err(),
            X509SvidError::UnparseableExtension {
                extension: "BasicConstraints",
                ..
            }
        ));
    }

    #[test]
    fn test_leaf_unparseable_key_usage() {
        let cert_bytes: &[u8] = include_bytes!("testdata/svid/x509/svid-with-dns.der");
        let key_bytes: &[u8] = include_bytes!("testdata/svid/x509/svid-with-dns-key.der");

        let corrupted = corrupt_extension_value(cert_bytes, OID_KEY_USAGE_DER);
        let result = X509Svid::parse_from_der(&corrupted, key_bytes);

        assert!(matches!(
            result.unwrap_err(),
            X509SvidError::UnparseableExtension {
                extension: "KeyUsage",
                ..
            }
        ));
    }

    #[test]
    fn test_signing_cert_unparseable_basic_constraints() {
        let chain_bytes: &[u8] = include_bytes!("testdata/svid/x509/1-svid-chain.der");
        let key_bytes: &[u8] = include_bytes!("testdata/svid/x509/1-key.der");

        let mut certs = split_der_chain(chain_bytes).into_iter();
        let leaf = certs.next().unwrap();
        let signing = certs.next().unwrap();

        // Corrupt BasicConstraints in the signing certificate only
        let corrupted_signing = corrupt_extension_value(&signing, OID_BASIC_CONSTRAINTS_DER);
        let mut corrupted_chain = leaf;
        corrupted_chain.extend_from_slice(&corrupted_signing);

        let result = X509Svid::parse_from_der(&corrupted_chain, key_bytes);

        assert!(matches!(
            result.unwrap_err(),
            X509SvidError::UnparseableExtension {
                extension: "BasicConstraints",
                ..
            }
        ));
    }

    #[test]
    fn test_signing_cert_unparseable_key_usage() {
        let chain_bytes: &[u8] = include_bytes!("testdata/svid/x509/1-svid-chain.der");
        let key_bytes: &[u8] = include_bytes!("testdata/svid/x509/1-key.der");

        let mut certs = split_der_chain(chain_bytes).into_iter();
        let leaf = certs.next().unwrap();
        let signing = certs.next().unwrap();

        // Corrupt KeyUsage in the signing certificate only
        let corrupted_signing = corrupt_extension_value(&signing, OID_KEY_USAGE_DER);
        let mut corrupted_chain = leaf;
        corrupted_chain.extend_from_slice(&corrupted_signing);

        let result = X509Svid::parse_from_der(&corrupted_chain, key_bytes);

        assert!(matches!(
            result.unwrap_err(),
            X509SvidError::UnparseableExtension {
                extension: "KeyUsage",
                ..
            }
        ));
    }

    #[expect(
        clippy::unwrap_used,
        reason = "test helper generating known-valid X.509 certs"
    )]
    fn generate_leaf_cert_with_san(san: openssl::x509::X509Extension) -> (Vec<u8>, Vec<u8>) {
        use openssl::asn1::Asn1Time;
        use openssl::bn::BigNum;
        use openssl::hash::MessageDigest;
        use openssl::nid::Nid;
        use openssl::pkey::PKey;
        use openssl::rsa::Rsa;
        use openssl::x509::extension::{BasicConstraints, KeyUsage};
        use openssl::x509::{X509NameBuilder, X509};

        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();

        let mut name_builder = X509NameBuilder::new().unwrap();
        name_builder
            .append_entry_by_nid(Nid::COMMONNAME, "spiffe-test")
            .unwrap();
        let name = name_builder.build();

        let mut builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();

        let mut serial_bn = BigNum::new().unwrap();
        serial_bn
            .rand(128, openssl::bn::MsbOption::MAYBE_ZERO, false)
            .unwrap();
        let serial = serial_bn.to_asn1_integer().unwrap();
        builder.set_serial_number(&serial).unwrap();

        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();

        let not_before = Asn1Time::days_from_now(0).unwrap();
        let not_after = Asn1Time::days_from_now(365).unwrap();
        builder.set_not_before(&not_before).unwrap();
        builder.set_not_after(&not_after).unwrap();

        builder.set_pubkey(&pkey).unwrap();

        // For leaf SVIDs, CA must be false.
        let basic_constraints = BasicConstraints::new().critical().build().unwrap();
        builder.append_extension(basic_constraints).unwrap();

        let key_usage = KeyUsage::new().digital_signature().build().unwrap();
        builder.append_extension(key_usage).unwrap();

        builder.append_extension(san).unwrap();

        builder.sign(&pkey, MessageDigest::sha256()).unwrap();

        let cert = builder.build();
        let cert_der = cert.to_der().unwrap();
        // The library expects PKCS#8 DER for `PrivateKey`.
        let key_der = pkey.private_key_to_pkcs8().unwrap();

        (cert_der, key_der)
    }

    #[expect(
        clippy::unwrap_used,
        reason = "test helper operating on generated X.509 fixtures"
    )]
    fn generate_leaf_cert_with_uri_sans(uris: &[&str]) -> (Vec<u8>, Vec<u8>) {
        let builder = openssl::x509::X509::builder().unwrap();
        let context = builder.x509v3_context(None, None);
        let mut san = openssl::x509::extension::SubjectAlternativeName::new();
        for uri in uris {
            san.uri(uri);
        }
        generate_leaf_cert_with_san(san.build(&context).unwrap())
    }

    /// Encodes a short `GeneralNames` sequence directly so OpenSSL cannot normalize
    /// the invalid UTF-8 URI value before the certificate is signed.
    #[expect(
        clippy::unwrap_used,
        reason = "test helper operating on generated X.509 fixtures"
    )]
    fn generate_leaf_cert_with_raw_san(names: &[u8]) -> (Vec<u8>, Vec<u8>) {
        use openssl::asn1::{Asn1Object, Asn1OctetString};
        use openssl::x509::X509Extension;

        assert!(names.len() < 128);
        let mut san_der = vec![0x30, u8::try_from(names.len()).unwrap()];
        san_der.extend_from_slice(names);
        let oid = Asn1Object::from_str("2.5.29.17").unwrap();
        let value = Asn1OctetString::new_from_bytes(&san_der).unwrap();
        let san = X509Extension::new_from_der(&oid, false, &value).unwrap();
        generate_leaf_cert_with_san(san)
    }

    const VALID_URI_SAN: &[u8] = b"\x86\x1dspiffe://example.org/workload";
    const INVALID_URI_SAN: &[u8] = b"\x86\x01\xff";

    #[expect(
        clippy::unwrap_used,
        reason = "test helper operating on generated X.509 fixtures"
    )]
    fn leaf_with_malformed_uri_san(invalid_first: bool) -> (Vec<u8>, Vec<u8>) {
        let names = if invalid_first {
            [INVALID_URI_SAN, VALID_URI_SAN].concat()
        } else {
            [VALID_URI_SAN, INVALID_URI_SAN].concat()
        };
        let (cert, key) = generate_leaf_cert_with_raw_san(&names);
        let (_, parsed) = x509_parser::parse_x509_certificate(&cert).unwrap();
        let san = parsed.subject_alternative_name().unwrap().unwrap();
        let invalid = if invalid_first {
            san.value.general_names.first()
        } else {
            san.value.general_names.last()
        };
        assert!(matches!(
            invalid,
            Some(x509_parser::extensions::GeneralName::Invalid(tag, bytes))
                if tag.0 == 6 && *bytes == [0xff]
        ));
        (cert, key)
    }

    #[expect(
        clippy::unwrap_used,
        reason = "test helper operating on generated X.509 fixtures"
    )]
    fn assert_malformed_uri_extraction_rejected(invalid_first: bool) {
        let (cert, _) = leaf_with_malformed_uri_san(invalid_first);
        assert!(matches!(
            spiffe::cert::spiffe_id_from_der(&cert),
            Err(CertificateError::ParseX509Certificate(_))
        ));
        let certificate = spiffe::cert::Certificate::try_from(cert).unwrap();
        assert!(matches!(
            certificate.spiffe_id(),
            Err(CertificateError::ParseX509Certificate(_))
        ));
    }

    #[test]
    fn test_extraction_malformed_uri_san_first() {
        assert_malformed_uri_extraction_rejected(true);
    }

    #[test]
    fn test_extraction_malformed_uri_san_last() {
        assert_malformed_uri_extraction_rejected(false);
    }

    fn assert_malformed_uri_admission_rejected(invalid_first: bool) {
        let (cert, key) = leaf_with_malformed_uri_san(invalid_first);
        assert!(matches!(
            X509Svid::parse_from_der(&cert, &key),
            Err(X509SvidError::Certificate(
                CertificateError::ParseX509Certificate(_)
            ))
        ));
    }

    #[test]
    fn test_admission_malformed_uri_san_first() {
        assert_malformed_uri_admission_rejected(true);
    }

    #[test]
    fn test_admission_malformed_uri_san_last() {
        assert_malformed_uri_admission_rejected(false);
    }

    #[test]
    fn test_single_malformed_uri_san_is_rejected() {
        let (cert, key) = generate_leaf_cert_with_raw_san(INVALID_URI_SAN);
        assert!(matches!(
            spiffe::cert::spiffe_id_from_der(&cert),
            Err(CertificateError::ParseX509Certificate(_))
        ));
        assert!(matches!(
            X509Svid::parse_from_der(&cert, &key),
            Err(X509SvidError::Certificate(
                CertificateError::ParseX509Certificate(_)
            ))
        ));
    }

    /// A SAN extension whose `GeneralNames` can't be decoded at all is a parse
    /// error with a fixed message. The parser's own error is the `source()`, not
    /// part of `Display`.
    #[test]
    fn test_undecodable_san_extension_has_fixed_message() {
        use std::error::Error as _;

        // A `GeneralNames` entry whose length runs past the end of the SEQUENCE.
        let (cert, _) = generate_leaf_cert_with_raw_san(b"\x86\x05a");
        let Err(error) = spiffe::cert::spiffe_id_from_der(&cert) else {
            panic!("an undecodable SAN extension must be rejected");
        };
        let message = error.to_string();
        assert!(
            !message.contains("ParseError {"),
            "Display leaks parser Debug output: {message}"
        );
        assert!(
            matches!(error, CertificateError::ParseX509Certificate(_)),
            "{error:?}"
        );
        assert_eq!(message, "failed parsing X.509 certificate");
        let source = error.source().map(ToString::to_string).unwrap_or_default();
        assert!(
            source.contains("BER error"),
            "unexpected source: {source:?}"
        );
    }

    #[test]
    fn test_uri_san_controls() {
        // Non-URI names do not contribute to URI cardinality. An invalid DNS
        // decode must not be mistaken for an invalid URI decode either.
        for extra in [
            &b""[..],
            &b"\x82\x0bexample.org"[..],
            &b"\x87\x04\x7f\x00\x00\x01"[..],
            &b"\x81\x0da@example.org"[..],
            &b"\xa4\x02\x30\x00"[..],
            &b"\x82\x01\xff"[..],
        ] {
            let names = [VALID_URI_SAN, extra].concat();
            let (cert, key) = generate_leaf_cert_with_raw_san(&names);
            let expected = SpiffeId::new("spiffe://example.org/workload").unwrap();
            assert_eq!(spiffe::cert::spiffe_id_from_der(&cert).unwrap(), expected);
            let certificate = spiffe::cert::Certificate::try_from(cert.as_slice()).unwrap();
            assert_eq!(certificate.spiffe_id().unwrap(), expected);
            assert_eq!(
                X509Svid::parse_from_der(&cert, &key).unwrap().spiffe_id(),
                &expected
            );
        }
    }

    fn generate_leaf_cert_with_spiffe_uri(uri: &str) -> (Vec<u8>, Vec<u8>) {
        generate_leaf_cert_with_uri_sans(&[uri])
    }

    /// SPIFFE URI with total UTF-8 byte length `total_len` (must fit `spiffe://example.org/` + padding).
    fn spiffe_uri_with_byte_length(total_len: usize) -> String {
        const PREFIX: &str = "spiffe://example.org/";
        assert!(
            total_len >= PREFIX.len(),
            "total_len must cover SPIFFE URI prefix"
        );
        let pad = total_len - PREFIX.len();
        format!("{PREFIX}{}", "x".repeat(pad))
    }

    #[test]
    fn test_leaf_spiffe_id_with_path_is_accepted() {
        let (cert_der, key_der) =
            generate_leaf_cert_with_spiffe_uri("spiffe://example.org/workload");

        let x509_svid = X509Svid::parse_from_der(&cert_der, &key_der).unwrap();

        assert_eq!(
            x509_svid.spiffe_id().to_string(),
            "spiffe://example.org/workload"
        );
    }

    #[test]
    fn test_leaf_spiffe_id_without_path_is_rejected() {
        let (cert_der, key_der) = generate_leaf_cert_with_spiffe_uri("spiffe://example.org");

        let result = X509Svid::parse_from_der(&cert_der, &key_der);

        assert!(matches!(
            result.unwrap_err(),
            X509SvidError::LeafSpiffeIdMissingPath
        ));
    }

    #[test]
    fn test_leaf_with_multiple_uri_sans_is_rejected() {
        for uris in [
            [
                "spiffe://example.org/workload",
                "https://example.org/not-allowed",
            ],
            [
                "https://example.org/not-allowed",
                "spiffe://example.org/workload",
            ],
            [
                "spiffe://example.org/workload",
                "spiffe://example.org/other",
            ],
        ] {
            let (cert_der, key_der) = generate_leaf_cert_with_uri_sans(&uris);
            assert!(matches!(
                spiffe::cert::spiffe_id_from_der(&cert_der),
                Err(CertificateError::MultipleUriSanEntries)
            ));
            assert!(matches!(
                X509Svid::parse_from_der(&cert_der, &key_der),
                Err(X509SvidError::Certificate(
                    CertificateError::MultipleUriSanEntries
                ))
            ));
        }
    }

    #[test]
    fn test_leaf_single_oversized_uri_san_is_rejected() {
        // Matches `MAX_URI_LENGTH` in `spiffe::cert::parsing`.
        const MAX_URI_LEN: usize = 2048;

        let oversized_uri = spiffe_uri_with_byte_length(MAX_URI_LEN + 1);
        assert_eq!(oversized_uri.len(), MAX_URI_LEN + 1);

        let (cert_der, key_der) = generate_leaf_cert_with_uri_sans(&[&oversized_uri]);

        let result = X509Svid::parse_from_der(&cert_der, &key_der);

        assert!(matches!(
            result.unwrap_err(),
            X509SvidError::Certificate(CertificateError::OversizedUriSan {
                max: MAX_URI_LEN,
                ..
            })
        ));
    }

    #[test]
    fn test_leaf_valid_spiffe_uri_then_oversized_second_uri_san_is_multiple_entries() {
        const MAX_URI_LEN: usize = 2048;
        let oversized_uri = spiffe_uri_with_byte_length(MAX_URI_LEN + 1);

        let (cert_der, key_der) = generate_leaf_cert_with_uri_sans(&[
            "spiffe://example.org/workload",
            oversized_uri.as_str(),
        ]);

        let result = X509Svid::parse_from_der(&cert_der, &key_der);

        assert!(matches!(
            result.unwrap_err(),
            X509SvidError::Certificate(CertificateError::MultipleUriSanEntries)
        ));
    }

    /// `Display` forwards the dependency error. A further cause must not repeat that text.
    fn assert_forwards_without_repeating(error: &impl std::error::Error) {
        let displayed = error.to_string();
        assert_ne!(displayed, "");
        if let Some(cause) = std::error::Error::source(error) {
            assert_ne!(cause.to_string(), displayed);
        }
    }

    mod key_match {
        use spiffe::cert::error::PrivateKeyError;
        use spiffe::{X509Svid, X509SvidError};

        const P256_LEAF: &[u8] = include_bytes!("testdata/svid/x509/key-match/p256-leaf.der");
        const P256_KEY: &[u8] = include_bytes!("testdata/svid/x509/key-match/p256-key.der");
        const P256_OTHER_KEY: &[u8] =
            include_bytes!("testdata/svid/x509/key-match/p256-other-key.der");
        const P256_COMPRESSED_KEY: &[u8] =
            include_bytes!("testdata/svid/x509/key-match/p256-compressed-key.der");
        const P256_NO_PUBLIC_KEY: &[u8] =
            include_bytes!("testdata/svid/x509/key-match/p256-no-public-key.der");
        const P256_ODD_LEAF: &[u8] =
            include_bytes!("testdata/svid/x509/key-match/p256-odd-leaf.der");
        const P256_ODD_COMPRESSED_KEY: &[u8] =
            include_bytes!("testdata/svid/x509/key-match/p256-odd-compressed-key.der");
        const P256_V2_KEY: &[u8] = include_bytes!("testdata/svid/x509/key-match/p256-v2-key.der");
        const P256_V2_BOTH_KEY: &[u8] =
            include_bytes!("testdata/svid/x509/key-match/p256-v2-both-key.der");
        const P256_V2_CONFLICTING_KEY: &[u8] =
            include_bytes!("testdata/svid/x509/key-match/p256-v2-conflicting-key.der");
        const P256_CONFLICTING_CURVES_KEY: &[u8] =
            include_bytes!("testdata/svid/x509/key-match/p256-conflicting-curves-key.der");
        const P384_LEAF: &[u8] = include_bytes!("testdata/svid/x509/key-match/p384-leaf.der");
        const P384_KEY: &[u8] = include_bytes!("testdata/svid/x509/key-match/p384-key.der");
        const RSA_LEAF: &[u8] = include_bytes!("testdata/svid/x509/key-match/rsa-leaf.der");
        const RSA_KEY: &[u8] = include_bytes!("testdata/svid/x509/key-match/rsa-key.der");
        const RSA_OTHER_KEY: &[u8] =
            include_bytes!("testdata/svid/x509/key-match/rsa-other-key.der");
        const RSA_OTHER_EXPONENT_KEY: &[u8] =
            include_bytes!("testdata/svid/x509/key-match/rsa-other-exponent-key.der");
        const ED25519_LEAF: &[u8] = include_bytes!("testdata/svid/x509/key-match/ed25519-leaf.der");
        const ED25519_KEY: &[u8] = include_bytes!("testdata/svid/x509/key-match/ed25519-key.der");

        fn parse_both(chain: &[u8], key: &[u8]) -> [Result<X509Svid, X509SvidError>; 2] {
            [
                X509Svid::parse_from_der(chain, key),
                X509Svid::parse_from_der_with_hint(chain, key, Some("internal".into())),
            ]
        }

        #[test]
        fn accepts_a_key_that_matches_the_leaf() {
            for (name, chain, key) in [
                ("P-256", P256_LEAF, P256_KEY),
                (
                    "P-256, compressed embedded point, even y",
                    P256_LEAF,
                    P256_COMPRESSED_KEY,
                ),
                (
                    "P-256, compressed embedded point, odd y",
                    P256_ODD_LEAF,
                    P256_ODD_COMPRESSED_KEY,
                ),
                ("P-256, PKCS#8 v2 public key only", P256_LEAF, P256_V2_KEY),
                (
                    "P-256, PKCS#8 v2 and compressed ECPrivateKey public keys",
                    P256_LEAF,
                    P256_V2_BOTH_KEY,
                ),
                ("P-384", P384_LEAF, P384_KEY),
                ("RSA", RSA_LEAF, RSA_KEY),
            ] {
                for result in parse_both(chain, key) {
                    let svid = result.unwrap_or_else(|e| panic!("{name}: {e:?}"));
                    assert_eq!(svid.private_key().as_bytes(), key, "{name}");
                }
            }
        }

        /// Every pre-existing SVID fixture pair still parses.
        #[test]
        fn accepts_every_existing_svid_fixture() {
            for (chain, key) in [
                (
                    &include_bytes!("testdata/svid/x509/1-svid-chain.der")[..],
                    &include_bytes!("testdata/svid/x509/1-key.der")[..],
                ),
                (
                    include_bytes!("testdata/svid/x509/svid-with-dns.der"),
                    include_bytes!("testdata/svid/x509/svid-with-dns-key.der"),
                ),
                (
                    include_bytes!("testdata/svid/x509/empty-subject-name.der"),
                    include_bytes!("testdata/svid/x509/empty-subject-name-key.der"),
                ),
                (
                    include_bytes!("testdata/svid/x509/expired-svid-chain.der"),
                    include_bytes!("testdata/svid/x509/expired-key.der"),
                ),
            ] {
                for result in parse_both(chain, key) {
                    result.unwrap();
                }
            }
        }

        #[test]
        fn rejects_a_key_of_the_same_type_that_does_not_match() {
            for (name, chain, key) in [
                ("P-256", P256_LEAF, P256_OTHER_KEY),
                (
                    "P-256, even y leaf, odd y key",
                    P256_LEAF,
                    P256_ODD_COMPRESSED_KEY,
                ),
                (
                    "P-256, odd y leaf, even y key",
                    P256_ODD_LEAF,
                    P256_COMPRESSED_KEY,
                ),
                (
                    "P-256, PKCS#8 v2 public key only",
                    P256_ODD_LEAF,
                    P256_V2_KEY,
                ),
                ("RSA", RSA_LEAF, RSA_OTHER_KEY),
                (
                    "RSA, same modulus, other public exponent",
                    RSA_LEAF,
                    RSA_OTHER_EXPONENT_KEY,
                ),
                (
                    "P-256, existing fixtures",
                    &include_bytes!("testdata/svid/x509/1-svid-chain.der")[..],
                    &include_bytes!("testdata/svid/x509/svid-with-dns-key.der")[..],
                ),
            ] {
                for result in parse_both(chain, key) {
                    assert!(
                        matches!(result, Err(X509SvidError::PrivateKeyMismatch)),
                        "{name}: {result:?}"
                    );
                }
            }
        }

        #[test]
        fn rejects_a_key_of_another_type() {
            for (name, chain, key) in [
                ("P-256 leaf, RSA key", P256_LEAF, RSA_KEY),
                ("RSA leaf, P-256 key", RSA_LEAF, P256_KEY),
                ("P-256 leaf, P-384 key", P256_LEAF, P384_KEY),
                ("P-384 leaf, P-256 key", P384_LEAF, P256_KEY),
                ("P-256 leaf, Ed25519 key", P256_LEAF, ED25519_KEY),
                ("Ed25519 leaf, P-256 key", ED25519_LEAF, P256_KEY),
            ] {
                for result in parse_both(chain, key) {
                    assert!(
                        matches!(result, Err(X509SvidError::PrivateKeyMismatch)),
                        "{name}: {result:?}"
                    );
                }
            }
        }

        /// A key whose match cannot be checked is rejected, not accepted unchecked.
        #[test]
        fn rejects_a_key_whose_match_cannot_be_checked() {
            for (name, chain, key) in [
                ("Ed25519 PKCS#8 v1", ED25519_LEAF, ED25519_KEY),
                (
                    "EC key without its public key",
                    P256_LEAF,
                    P256_NO_PUBLIC_KEY,
                ),
            ] {
                for result in parse_both(chain, key) {
                    assert!(
                        matches!(result, Err(X509SvidError::UnsupportedPrivateKey)),
                        "{name}: {result:?}"
                    );
                }
            }
        }

        /// A key holding two public keys that differ is malformed, whichever
        /// one the leaf has.
        #[test]
        fn rejects_a_key_whose_two_public_keys_differ() {
            for result in parse_both(P256_LEAF, P256_V2_CONFLICTING_KEY) {
                assert!(
                    matches!(result, Err(X509SvidError::PrivateKey(_))),
                    "{result:?}"
                );
            }
        }

        #[test]
        fn rejects_a_key_whose_curve_identifiers_disagree() {
            for result in parse_both(P256_LEAF, P256_KEY) {
                result.unwrap();
            }
            for result in parse_both(P256_LEAF, P256_CONFLICTING_CURVES_KEY) {
                assert!(
                    matches!(
                        result,
                        Err(X509SvidError::PrivateKey(PrivateKeyError::DecodePkcs8(_)))
                    ),
                    "{result:?}"
                );
            }
        }

        #[test]
        fn key_errors_do_not_print_key_material() {
            let mismatch = X509Svid::parse_from_der(P256_LEAF, P256_OTHER_KEY).unwrap_err();
            assert_eq!(
                mismatch.to_string(),
                "private key does not match the leaf certificate's public key"
            );
            let unsupported = X509Svid::parse_from_der(ED25519_LEAF, ED25519_KEY).unwrap_err();
            assert_eq!(
                unsupported.to_string(),
                "cannot check that the private key matches the leaf certificate's public key"
            );
            for error in [mismatch, unsupported] {
                assert!(std::error::Error::source(&error).is_none());
                assert!(!format!("{error:?}").contains(char::is_numeric));
            }
        }
    }
}
