//! `database_password`: the Postgres password given apart from the URL.
//!
//! Needs Postgres: set `LANLORD_TEST_DATABASE_URL` (see the README). Without
//! it only the SQLite case runs. The test creates a login role with a password
//! that would break inside a URL, connects as that role and drops it again.

use std::{
    io::Write,
    sync::{Arc, Mutex},
};

use lanlord::db::{Backend, Db};
use sqlx::{Connection, PgConnection};

const ROLE: &str = "lanlord_password_test";
// Each of these characters would need escaping in a URL.
const PASSWORD: &str = "p@ss:w/rd%40#?";

/// Collects everything logged, at every level, while it is the default subscriber.
#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl Write for LogBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LogBuffer {
    fn install(&self) -> tracing::subscriber::DefaultGuard {
        let writer = self.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::set_default(subscriber)
    }

    fn contents(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

#[tokio::test]
async fn postgres_password_apart_from_url() {
    let Ok(admin_url) = std::env::var("LANLORD_TEST_DATABASE_URL") else {
        eprintln!("LANLORD_TEST_DATABASE_URL not set; skipping the Postgres test");
        return;
    };
    // Make sure the schema exists before the test role connects.
    Db::connect_with(&admin_url, 1).await.unwrap();

    let mut url = url::Url::parse(&admin_url).unwrap();
    let admin_user = url.username().replace('"', "\"\"");
    let mut admin = PgConnection::connect(&admin_url).await.unwrap();
    let quoted = PASSWORD.replace('\'', "''");
    for sql in [
        format!("DROP ROLE IF EXISTS {ROLE}"),
        format!("CREATE ROLE {ROLE} LOGIN PASSWORD '{quoted}'"),
        // Membership lends the role the admin's rights on lanlord's tables,
        // which the migration check at connect needs.
        format!("GRANT \"{admin_user}\" TO {ROLE}"),
    ] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
            .execute(&mut admin)
            .await
            .unwrap();
    }

    // The same server and database as the admin URL, as the test role, without
    // a password; then with a wrong one, which the setting must override.
    url.set_username(ROLE).unwrap();
    url.set_password(None).unwrap();
    let no_password = url.to_string();
    url.set_password(Some("wrong")).unwrap();
    let wrong_password = url.to_string();

    let logs = LogBuffer::default();
    {
        let _guard = logs.install();
        let db = Db::connect_with_password(&no_password, Some(PASSWORD), 1)
            .await
            .expect("connects with the password apart from the URL");
        assert_eq!(db.backend(), Backend::Postgres);
        db.ping().await.unwrap();

        Db::connect_with_password(&wrong_password, Some(PASSWORD), 1)
            .await
            .expect("the password setting overrides the one in the URL");

        let err = Db::connect_with_password(&no_password, Some("not-it"), 1)
            .await
            .err()
            .expect("a wrong password is refused");
        assert!(!format!("{err:#}").contains("not-it"));
    }

    // Not reached when an assertion fails; the next run drops the role first.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP ROLE IF EXISTS {ROLE}")))
        .execute(&mut admin)
        .await
        .unwrap();

    let logs = logs.contents();
    assert!(
        !logs.is_empty(),
        "nothing was logged; the check proves nothing"
    );
    assert!(!logs.contains(PASSWORD), "the password was logged:\n{logs}");
}

#[tokio::test]
async fn sqlite_ignores_password() {
    let logs = LogBuffer::default();
    let _guard = logs.install();
    let db = Db::connect_with_password("sqlite::memory:", Some(PASSWORD), 1)
        .await
        .unwrap();
    assert_eq!(db.backend(), Backend::Sqlite);
    let logs = logs.contents();
    assert!(logs.contains("database_password is set but the database is SQLite"));
    assert!(!logs.contains(PASSWORD));
}
