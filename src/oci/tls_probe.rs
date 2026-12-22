//! Whether a failed request means the registry speaks no TLS (§8.3).

use std::io;

use ureq::Timeout;

/// Why the check for TLS failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ProbeFailure {
    /// No connection, or no TLS handshake on it.
    NoTls,
    /// The connection broke, during the handshake or after it.
    Unclear,
    /// The registry speaks TLS, or the failure says nothing about it.
    Other,
}

impl ProbeFailure {
    pub(super) fn of(e: &ureq::Error) -> Self {
        use ureq::Error;
        match e {
            Error::ConnectionFailed
            | Error::Tls(_)
            | Error::Rustls(_)
            | Error::Timeout(Timeout::Connect) => Self::NoTls,
            Error::Io(e) => Self::of_io(e.kind()),
            _ => Self::Other,
        }
    }

    fn of_io(kind: io::ErrorKind) -> Self {
        match kind {
            // rustls reports an answer that is not TLS as `InvalidData`.
            io::ErrorKind::InvalidData
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable => Self::NoTls,
            _ => Self::Unclear,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn io_failure(kind: io::ErrorKind) -> ProbeFailure {
        ProbeFailure::of(&ureq::Error::Io(kind.into()))
    }

    #[test]
    fn only_a_failed_connection_or_handshake_means_no_tls() {
        for kind in [io::ErrorKind::InvalidData, io::ErrorKind::ConnectionRefused] {
            assert_eq!(io_failure(kind), ProbeFailure::NoTls);
        }
        for kind in [io::ErrorKind::UnexpectedEof, io::ErrorKind::ConnectionReset] {
            assert_eq!(io_failure(kind), ProbeFailure::Unclear);
        }
        let connect = ureq::Error::Timeout(Timeout::Connect);
        assert_eq!(ProbeFailure::of(&connect), ProbeFailure::NoTls);
    }

    #[test]
    fn a_slow_answer_over_tls_never_falls_back_to_http() {
        for timeout in [Timeout::PerRead, Timeout::RecvResponse, Timeout::Global] {
            let error = ureq::Error::Timeout(timeout);
            assert!(ProbeFailure::of(&error) == ProbeFailure::Other);
        }
    }
}
