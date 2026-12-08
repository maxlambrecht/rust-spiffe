//! Clients for SPIRE agent APIs served on the agent's admin socket.
//!
//! [`delegated_identity`] is the only one so far. Enable the socket with
//! `admin_socket_path` in the [agent configuration file].
//!
//! [agent configuration file]: https://spiffe.io/docs/latest/deploying/spire_agent/#agent-configuration-file

pub mod delegated_identity;
