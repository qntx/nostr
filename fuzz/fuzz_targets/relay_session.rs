#![allow(clippy::disallowed_methods, reason = "tests and benches may parse fixture JSON freely")]
#![no_main]

use libfuzzer_sys::fuzz_target;
use nk_core::RelayMessage;

fuzz_target!(|data: &str| {
    let Some(mut session) = nk::fuzz::relay_session() else {
        return;
    };
    let opened = session.counts().requests;
    let mut disconnected = false;

    for (index, frame) in data.split('\n').enumerate() {
        session.frame(frame);

        match frame.len() % 16 {
            0 => {
                let challenge = RelayMessage::from_json(frame)
                    .ok()
                    .and_then(|message| match message {
                        RelayMessage::Auth { challenge } => Some(challenge.into_owned()),
                        _ => None,
                    })
                    .unwrap_or_else(|| String::from("fuzz-challenge"));
                session.signed(1 + (index as u64 % 4), &challenge);
            }
            1 => session.sign_failed(1 + (index as u64 % 4)),
            2 => session.auth_expired(1 + (index as u64 % 4)),
            3 => {
                let counts = session.disconnected();
                disconnected = true;
                assert_eq!(counts.one_shots, 0, "disconnect must drop every one-shot");
            }
            _ => {}
        }

        let counts = session.counts();
        assert!(
            counts.requests <= opened,
            "relay frames must not grow the request table"
        );
        if disconnected {
            assert_eq!(
                counts.one_shots, 0,
                "one-shots must not return after disconnect"
            );
        }
    }
});
