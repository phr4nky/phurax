//! The mailer end to end: mails leave with the transaction and reach a real
//! SMTP server with the right envelope (blind copies only in the envelope),
//! retried when it is down; in test they are kept in memory.
//!
//! One test, in phases: every application runs an outbox relay, and on a
//! shared database (CI runs `--all-features` against one PostgreSQL) a
//! second application would send the first one's mails.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use phurax::db::Db;
use phurax::prelude::*;
use phurax::testing::TestApp;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[service]
struct Orders {
    #[inject]
    db: Db,
    #[inject]
    mailer: Mailer,
}

impl Orders {
    async fn place(&self, email: &str, commit: bool) -> Result<String> {
        let mut tx = self.db.pool().begin().await.map_err(Error::internal)?;
        let mail = Mail::new()
            .to(email)
            .bcc("audit@shop.example")
            .subject("Your order")
            .text("Order confirmed.\n.\nThat dot was alone on its line.")
            .attach("order.txt", "text/plain", b"order 1".to_vec());
        let id = self.mailer.send(&mut tx, mail).await?;
        if commit {
            tx.commit().await.map_err(Error::internal)?;
        } else {
            tx.rollback().await.map_err(Error::internal)?;
        }
        Ok(id)
    }
}

#[derive(Default)]
struct Smtp {
    /// Envelope recipients and the DATA of each accepted mail.
    accepted: Mutex<Vec<(Vec<String>, String)>>,
    /// `MAIL FROM` answered with 451 this many more times.
    down: Mutex<u32>,
}

/// A minimal SMTP server without TLS, for the test profile only.
async fn smtp_server(down: u32) -> (u16, Arc<Smtp>) {
    let state = Arc::new(Smtp {
        down: Mutex::new(down),
        ..Smtp::default()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let shared = state.clone();
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let state = shared.clone();
            tokio::spawn(async move {
                let (read, mut write) = socket.into_split();
                let mut lines = BufReader::new(read);
                write.write_all(b"220 fake ESMTP\r\n").await.unwrap();
                let mut rcpt = Vec::new();
                let mut line = String::new();
                loop {
                    line.clear();
                    if lines.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let cmd = line.trim_end().to_ascii_uppercase();
                    let reply: &[u8] = if cmd.starts_with("EHLO") {
                        b"250-fake\r\n250 8BITMIME\r\n"
                    } else if cmd.starts_with("MAIL FROM") {
                        let mut down = state.down.lock().unwrap();
                        if *down > 0 {
                            *down -= 1;
                            b"451 try again later\r\n"
                        } else {
                            rcpt.clear();
                            b"250 ok\r\n"
                        }
                    } else if cmd.starts_with("RCPT TO") {
                        rcpt.push(line.trim_end()[8..].to_string());
                        b"250 ok\r\n"
                    } else if cmd == "DATA" {
                        write.write_all(b"354 go on\r\n").await.unwrap();
                        let mut data = String::new();
                        loop {
                            let mut l = String::new();
                            lines.read_line(&mut l).await.unwrap();
                            if l == ".\r\n" {
                                break;
                            }
                            data.push_str(&l);
                        }
                        state
                            .accepted
                            .lock()
                            .unwrap()
                            .push((std::mem::take(&mut rcpt), data));
                        b"250 queued\r\n"
                    } else if cmd == "QUIT" {
                        let _ = write.write_all(b"221 bye\r\n").await;
                        return;
                    } else {
                        b"250 ok\r\n"
                    };
                    write.write_all(reply).await.unwrap();
                }
            });
        }
    });
    (port, state)
}

#[phurax::test]
async fn mailer_end_to_end() {
    through_the_outbox_to_smtp().await;
    kept_in_memory_in_test().await;
    no_plain_text_when_starttls_is_missing().await;
}

async fn through_the_outbox_to_smtp() {
    let (port, smtp) = smtp_server(2).await;
    let app = TestApp::start_with(
        Phurax::builder()
            .set("outbox.poll_interval_ms", 50)
            .set("outbox.max_backoff_secs", 1)
            .set("mailer.from", "Shop <noreply@shop.example>")
            .set("mailer.host", "127.0.0.1")
            .set("mailer.port", i64::from(port))
            .set("mailer.tls", "none"),
    )
    .await;
    let orders = app.container().get::<Orders>().await.unwrap();
    orders
        .place("rolled-back@example.com", false)
        .await
        .unwrap();
    let id = orders.place("alice@example.com", true).await.unwrap();
    for _ in 0..200 {
        if !smtp.accepted.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (rcpt, data) = smtp.accepted.lock().unwrap()[0].clone();
    assert_eq!(*smtp.down.lock().unwrap(), 0, "retried after 451");
    // The blind copy is in the envelope, never in the message.
    assert!(
        rcpt.iter().any(|r| r.contains("audit@shop.example")),
        "{rcpt:?}"
    );
    assert!(
        rcpt.iter().any(|r| r.contains("alice@example.com")),
        "{rcpt:?}"
    );
    assert!(!data.contains("audit@shop.example"), "{data}");
    assert!(data.contains(&format!("Message-ID: {id}")), "{data}");
    assert!(data.contains("From: Shop <noreply@shop.example>"));
    // A lone dot in the body is escaped and does not end the mail early.
    assert!(data.contains("That dot was alone"), "{data}");
    // Nothing is kept in memory when a server is configured.
    assert!(app.mails().await.is_empty());

    // Refused before anything is recorded.
    let err = orders
        .place("x@example.com\r\nBcc: victim@example.com", true)
        .await
        .unwrap_err();
    assert_eq!(err.status().as_u16(), 400);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let accepted = smtp.accepted.lock().unwrap();
    assert_eq!(accepted.len(), 1, "the rolled-back mail never left");
    assert!(!accepted[0].0.iter().any(|r| r.contains("rolled-back")));
}

async fn kept_in_memory_in_test() {
    let app = TestApp::start().await;
    let mailer = app.container().get::<Mailer>().await.unwrap();
    assert!(mailer.is_mock());
    let id = mailer
        .send_now(
            Mail::new()
                .to("alice@example.com")
                .bcc("audit@shop.example")
                .subject("Your order")
                .text("Order confirmed.")
                .attach("order.txt", "text/plain", b"order 1".to_vec()),
        )
        .await
        .unwrap();
    let mails = app.wait_for_mails(1).await;
    assert_eq!(mails[0].message_id, id);
    assert_eq!(mails[0].to, ["alice@example.com"]);
    assert_eq!(mails[0].bcc, ["audit@shop.example"]);
    assert_eq!(mails[0].attachments[0].content, b"order 1");
}

async fn no_plain_text_when_starttls_is_missing() {
    // The server does not offer STARTTLS (an attacker stripped it): the mail
    // is not sent in clear text.
    let (port, smtp) = smtp_server(0).await;
    let app = TestApp::start_with(
        Phurax::builder()
            .set("mailer.from", "noreply@shop.example")
            .set("mailer.host", "127.0.0.1")
            .set("mailer.port", i64::from(port))
            .set("mailer.tls", "starttls")
            .set("mailer.username", "noreply@shop.example")
            .set("mailer.password", "secret"),
    )
    .await;
    let mailer = app.container().get::<Mailer>().await.unwrap();
    let err = mailer
        .send_now(Mail::new().to("alice@example.com").text("hi"))
        .await
        .unwrap_err();
    assert_eq!(err.status().as_u16(), 503, "{err}");
    assert!(!err.to_string().contains("secret"));
    assert!(smtp.accepted.lock().unwrap().is_empty());
}
