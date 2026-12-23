//! CalDAV connections that have no incoming mail account.

use std::time::Duration;

use envelope_dav::{Calendar, DavClient, DavError, ServiceType};
use envelope_ical::{Event, EventTime, mutate::ClientScheduling};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use super::calendar::{caldav_sync_calendar, dav_err, invitation_message, store_ics_in};
use crate::db::calendar::{self as cdb, CalendarRow, EventRow};
use crate::db::{mail, misc, now_ms};
use crate::engine::Engine;
use crate::error::{Error, Result};
use crate::model::{AccountKind, Address, EngineEvent, OutboxItem, Security, ServerConfig};
use crate::smtp::{self, SmtpAuth};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivateCalendarChoice {
    href: String,
    name: String,
    read_only: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum PrivateSmtp {
    Account {
        account_id: i64,
    },
    Server {
        server: ServerConfig,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sender_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sent_account_id: Option<i64>,
    },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivateCaldav {
    pub id: String,
    url: String,
    pub username: String,
    pub email: Option<String>,
    smtp: Option<PrivateSmtp>,
}

impl PrivateCaldav {
    pub(crate) fn sender_name(&self, engine: &Engine) -> Option<String> {
        match &self.smtp {
            Some(PrivateSmtp::Account { account_id }) => engine
                .account_row(*account_id)
                .ok()
                .map(|account| account.name),
            Some(PrivateSmtp::Server { sender_name, .. }) => sender_name.clone(),
            None => None,
        }
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty() && !name.chars().any(char::is_control))
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InvitationStatus {
    state: String,
    error: Option<String>,
}

fn source_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<PrivateCaldav> {
    let smtp_column = row.as_ref().column_index("smtp")?;
    let smtp: Option<String> = row.get(smtp_column)?;
    Ok(PrivateCaldav {
        id: row.get("id")?,
        url: row.get("url")?,
        username: row.get("username")?,
        email: row.get("organizer_email")?,
        smtp: smtp
            .map(|value| serde_json::from_str(&value))
            .transpose()
            .map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    smtp_column,
                    rusqlite::types::Type::Text,
                    Box::new(error),
                )
            })?,
    })
}

fn connection(db: &Connection, id: &str) -> Result<PrivateCaldav> {
    db.query_row(
        "SELECT id, url, username, organizer_email, smtp FROM private_caldav WHERE id = ?",
        [id],
        source_from_row,
    )
    .optional()?
    .ok_or_else(|| Error::NotFound("CalDAV connection".into()))
}

fn calendars(db: &Connection, id: &str) -> Result<Vec<CalendarRow>> {
    let mut stmt = db.prepare("SELECT * FROM calendars WHERE private_caldav_id = ?")?;
    Ok(stmt
        .query_map([id], cdb::calendar_from_row)?
        .collect::<rusqlite::Result<_>>()?)
}

fn password_key(id: &str) -> String {
    format!("private-caldav:{id}:password")
}

fn smtp_key(id: &str) -> String {
    format!("private-caldav:{id}:smtp")
}

fn client(url: &str, username: &str, password: &str) -> Result<DavClient> {
    let url = url::Url::parse(url.trim())
        .map_err(|_| Error::Invalid("Enter a valid HTTPS CalDAV URL".into()))?;
    if url.scheme() != "https"
        || !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(Error::Invalid(
            "Enter an HTTPS CalDAV URL without credentials, a query or a fragment".into(),
        ));
    }
    if username.is_empty()
        || username.chars().any(|c| c == ':' || c.is_control())
        || password.is_empty()
    {
        return Err(Error::Invalid(
            "Enter a valid CalDAV username and password".into(),
        ));
    }
    DavClient::builder(url.as_str())
        .same_origin_only()
        .auth(envelope_dav::Auth::basic(username, password))
        .build()
        .map_err(dav_err)
}

async fn discover(client: &DavClient) -> Result<Vec<Calendar>> {
    let url = client.base_url();
    let mut found = match client.get_calendar(url.as_str()).await {
        Ok(calendar) => vec![calendar],
        Err(error @ (DavError::Unauthorized | DavError::Network(_))) => return Err(dav_err(error)),
        Err(_) => {
            let discovery = client
                .discover_from(url.as_str(), ServiceType::CalDav)
                .await
                .map_err(dav_err)?;
            let mut calendars = Vec::new();
            for home in discovery.calendar_home_set {
                calendars.extend(client.list_calendars(&home).await.map_err(dav_err)?);
            }
            calendars
        }
    };
    let mut seen = std::collections::HashSet::new();
    found.retain(|calendar| {
        calendar.components.vevent
            && url::Url::parse(&calendar.href).is_ok_and(|href| href.origin() == url.origin())
            && seen.insert(calendar.href.clone())
    });
    if found.is_empty() {
        return Err(Error::NotFound(
            "No calendars were found on this CalDAV server".into(),
        ));
    }
    Ok(found)
}

fn calendar_name(calendar: &Calendar) -> &str {
    calendar
        .display_name
        .as_deref()
        .filter(|name| !name.trim().is_empty())
        .unwrap_or("Calendar")
}

pub(super) async fn connected_client(engine: &Engine, id: &str) -> Result<DavClient> {
    let source = engine.private_caldav(id)?;
    let password = engine
        .secrets
        .get(&password_key(id))
        .await?
        .ok_or_else(|| Error::Auth("CalDAV password missing".into()))?;
    client(&source.url, &source.username, &password)
}

async fn refresh(engine: &Engine, client: &DavClient, row: &CalendarRow) -> Result<()> {
    let calendar = client.get_calendar(&row.remote_id).await.map_err(dav_err)?;
    let changed = caldav_sync_calendar(engine, client, row, &calendar).await?;
    if row.read_only != calendar.read_only {
        engine.db.write(|tx| {
            tx.execute(
                "UPDATE calendars SET read_only = ? WHERE id = ?",
                params![calendar.read_only, row.id],
            )?;
            Ok(())
        })?;
    }
    if changed || row.read_only != calendar.read_only {
        notify(engine, vec![row.id]);
    }
    Ok(())
}

pub(crate) fn spawn_sync(engine: Engine) {
    tokio::spawn(async move {
        while !engine.shutdown.is_cancelled() {
            sync_all(&engine).await;
            tokio::select! {
                _ = engine.shutdown.cancelled() => return,
                _ = engine.private_caldav_wake.notified() => {},
                _ = tokio::time::sleep(Duration::from_secs(5 * 60)) => {},
            }
        }
    });
}

async fn sync_all(engine: &Engine) {
    let Ok(sources) = engine.private_caldav_sources() else {
        return;
    };
    for source in sources {
        let _guard = engine.private_caldav_lock.lock().await;
        let result = async {
            let client = connected_client(engine, &source.id).await?;
            for row in engine.db.read(|db| calendars(db, &source.id))? {
                if let Err(error) = refresh(engine, &client, &row).await {
                    tracing::warn!(calendar_id = row.id, "private CalDAV sync: {error}");
                }
            }
            Ok::<_, Error>(())
        }
        .await;
        if let Err(error) = result {
            tracing::warn!(source = source.id, "private CalDAV connection: {error}");
        }
    }
}

fn notify(engine: &Engine, calendar_ids: Vec<i64>) {
    engine.emit(EngineEvent::CalendarChanged { calendar_ids });
}

impl Engine {
    pub fn private_caldav_sources(&self) -> Result<Vec<PrivateCaldav>> {
        self.db.read(|db| {
            let mut stmt = db.prepare(
                "SELECT id, url, username, organizer_email, smtp FROM private_caldav ORDER BY username, url",
            )?;
            Ok(stmt
                .query_map([], source_from_row)?
                .collect::<rusqlite::Result<_>>()?)
        })
    }

    pub(crate) fn private_caldav(&self, id: &str) -> Result<PrivateCaldav> {
        self.db.read(|db| connection(db, id))
    }

    pub async fn discover_private_caldav(
        &self,
        url: &str,
        username: &str,
        password: &str,
    ) -> Result<Vec<PrivateCalendarChoice>> {
        let client = client(url, username.trim(), password)?;
        Ok(discover(&client)
            .await?
            .into_iter()
            .map(|calendar| PrivateCalendarChoice {
                name: calendar_name(&calendar).to_owned(),
                href: calendar.href,
                read_only: calendar.read_only,
            })
            .collect())
    }

    pub async fn add_private_caldav(
        &self,
        url: &str,
        username: &str,
        password: &str,
        selected: Vec<String>,
    ) -> Result<String> {
        if selected.is_empty() {
            return Err(Error::Invalid("Select at least one calendar".into()));
        }
        let username = username.trim();
        let client = client(url, username, password)?;
        let found = discover(&client).await?;
        let mut chosen = Vec::new();
        for calendar in found
            .into_iter()
            .filter(|calendar| selected.contains(&calendar.href))
        {
            let auto_schedules =
                !calendar.read_only && client.auto_schedules(&calendar.href).await.unwrap_or(false);
            chosen.push((calendar, auto_schedules));
        }
        if chosen.is_empty() {
            return Err(Error::Invalid(
                "The selected calendars are no longer available".into(),
            ));
        }
        let _guard = self.private_caldav_lock.lock().await;
        let canonical = client.base_url().as_str();
        let existing = self.db.read(|db| {
            Ok(db
                .query_row(
                    "SELECT id FROM private_caldav WHERE url = ? AND username = ?",
                    params![canonical, username],
                    |row| row.get::<_, String>(0),
                )
                .optional()?)
        })?;
        let id = existing
            .clone()
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let subscribed = self.db.read(|db| {
            let mut stmt = db.prepare(
                "SELECT c.remote_id FROM calendars c JOIN private_caldav p ON p.id = c.private_caldav_id
                 WHERE p.username = ?",
            )?;
            Ok(stmt.query_map([username], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<std::collections::HashSet<_>>>()?)
        })?;
        chosen.retain(|(calendar, _)| !subscribed.contains(&calendar.href));
        if chosen.is_empty() {
            return Err(Error::Invalid(
                "You are already subscribed to these calendars".into(),
            ));
        }
        let key = password_key(&id);
        let previous = if existing.is_some() {
            self.secrets.get(&key).await?
        } else {
            None
        };
        if existing.is_some() && previous.as_deref() != Some(password) {
            for row in self.db.read(|db| calendars(db, &id))? {
                client.get_calendar(&row.remote_id).await.map_err(dav_err)?;
            }
        }
        self.secrets.set(&key, password).await?;
        let result = self.db.write(|tx| {
            if existing.is_none() {
                let organizer = username.parse::<lettre::Address>().is_ok().then_some(username);
                tx.execute(
                    "INSERT INTO private_caldav (id, url, username, organizer_email) VALUES (?, ?, ?, ?)",
                    params![id, canonical, username, organizer],
                )?;
            }
            let mut ids = Vec::new();
            for (calendar, auto_schedules) in &chosen {
                tx.execute(
                    "INSERT INTO calendars (kind, private_caldav_id, remote_id, name, color, read_only, auto_schedules)
                     VALUES ('caldav', ?, ?, ?, ?, ?, ?)",
                    params![id, calendar.href, calendar_name(calendar),
                        calendar.color.as_deref().unwrap_or("#3e72d8"), calendar.read_only, auto_schedules],
                )?;
                ids.push(tx.last_insert_rowid());
            }
            Ok(ids)
        });
        if result.is_err() {
            if let Some(previous) = previous {
                let _ = self.secrets.set(&key, &previous).await;
            } else {
                let _ = self.secrets.delete(&key).await;
            }
        }
        let ids = result?;
        notify(self, ids);
        self.private_caldav_wake.notify_one();
        Ok(id)
    }

    pub async fn refresh_private_caldav(&self, calendar_id: i64) -> Result<()> {
        let _guard = self.private_caldav_lock.lock().await;
        let row = self.db.read(|db| cdb::get_calendar(db, calendar_id))?;
        let id = row
            .private_caldav_id
            .as_deref()
            .ok_or_else(|| Error::Invalid("Not a private CalDAV calendar".into()))?;
        refresh(self, &connected_client(self, id).await?, &row).await
    }

    pub async fn change_private_caldav_password(&self, id: &str, password: &str) -> Result<()> {
        let _guard = self.private_caldav_lock.lock().await;
        let source = self.private_caldav(id)?;
        let client = client(&source.url, &source.username, password)?;
        for row in self.db.read(|db| calendars(db, id))? {
            client.get_calendar(&row.remote_id).await.map_err(dav_err)?;
        }
        self.secrets.set(&password_key(id), password).await?;
        self.private_caldav_wake.notify_one();
        Ok(())
    }

    pub async fn disconnect_private_caldav(&self, id: &str) -> Result<()> {
        let _guard = self.private_caldav_lock.lock().await;
        let ids = self
            .db
            .read(|db| calendars(db, id))?
            .into_iter()
            .map(|row| row.id)
            .collect();
        self.db.write(|tx| {
            tx.execute("DELETE FROM private_caldav WHERE id = ?", [id])?;
            Ok(())
        })?;
        notify(self, ids);
        let password = self.secrets.delete(&password_key(id)).await;
        let smtp = self.secrets.delete(&smtp_key(id)).await;
        self.emit(EngineEvent::OutboxChanged);
        password.and(smtp)
    }

    /// Tests the SMTP route before saving it alongside the organizer address.
    pub async fn configure_private_caldav_smtp(
        &self,
        id: &str,
        config: Option<PrivateSmtp>,
        password: Option<String>,
        email: Option<String>,
    ) -> Result<()> {
        let _guard = self.private_caldav_lock.lock().await;
        let mut source = self.private_caldav(id)?;
        let previous_email = source.email.clone();
        if let Some(email) = email {
            let email = email.trim();
            if !email.is_empty() && email.parse::<lettre::Address>().is_err() {
                return Err(Error::Invalid(
                    "Enter a valid organizer email address".into(),
                ));
            }
            source.email = (!email.is_empty()).then(|| email.to_owned());
        }
        if config.is_none() || source.email != previous_email {
            let pending = self.db.read(|db| Ok(db.query_row(
                "SELECT EXISTS(SELECT 1 FROM private_caldav_invites i JOIN calendars c ON c.id = i.calendar_id
                 WHERE c.private_caldav_id = ? AND i.state IN ('pending', 'sending', 'failed', 'uncertain'))",
                [id], |row| row.get::<_, bool>(0),
            )?))?;
            if pending {
                return Err(Error::Invalid(
                    "This connection has unsent invitations".into(),
                ));
            }
        }
        if let Some(config) = &config {
            if let PrivateSmtp::Server {
                sent_account_id: Some(id),
                ..
            } = config
            {
                let account = self.account_row(*id)?;
                if !account.enabled || !has_imap_mailbox(&account) {
                    return Err(Error::Invalid(
                        "Choose an enabled IMAP account for the Sent folder".into(),
                    ));
                }
            }
            if let PrivateSmtp::Server { server, .. } = config
                && password.is_none()
                && !matches!(&source.smtp, Some(PrivateSmtp::Server { server: old, .. }) if old == server)
            {
                return Err(Error::Invalid(
                    "Enter the password for this SMTP server".into(),
                ));
            }
            let (server, auth, _) = smtp_route(self, &source, config, password.as_deref()).await?;
            smtp::test(&server, &auth, false).await?;
        }
        let dedicated = matches!(&config, Some(PrivateSmtp::Server { .. }));
        let key = smtp_key(id);
        let previous = if dedicated && password.is_some() {
            let previous = self.secrets.get(&key).await?;
            self.secrets
                .set(&key, password.as_deref().unwrap_or_default())
                .await?;
            Some(previous)
        } else {
            None
        };
        let result = self.db.write(|tx| {
            let config = config.as_ref().map(serde_json::to_string).transpose()?;
            tx.execute(
                "UPDATE private_caldav SET smtp = ?, organizer_email = ? WHERE id = ?",
                params![config, source.email, id],
            )?;
            Ok(())
        });
        if result.is_err() {
            match previous {
                Some(Some(previous)) => {
                    let _ = self.secrets.set(&key, &previous).await;
                }
                Some(None) => {
                    let _ = self.secrets.delete(&key).await;
                }
                None => {}
            }
            return result;
        }
        if !dedicated {
            self.secrets.delete(&key).await?;
        }
        Ok(())
    }

    pub(crate) fn private_invitation_status(
        &self,
        calendar_id: i64,
        uid: &str,
    ) -> Result<Option<InvitationStatus>> {
        self.db.read(|db| {
            Ok(db
                .query_row(
                    "SELECT CASE state WHEN 'awaiting_event' THEN 'pending' ELSE state END, error
                 FROM private_caldav_invites WHERE calendar_id = ? AND uid = ? ORDER BY id DESC LIMIT 1",
                    params![calendar_id, uid],
                    |row| {
                        Ok(InvitationStatus {
                            state: row.get(0)?,
                            error: row.get(1)?,
                        })
                    },
                )
                .optional()?)
        })
    }

    pub fn retry_private_invitation(&self, event_id: i64) -> Result<()> {
        let row = self.db.read(|db| cdb::get_event(db, event_id))?;
        let updated = self.db.write(|tx| {
            Ok(tx.execute(
                "UPDATE private_caldav_invites SET state = 'pending', error = NULL
                 WHERE id = (SELECT id FROM private_caldav_invites WHERE calendar_id = ? AND uid = ?
                             ORDER BY id DESC LIMIT 1) AND state IN ('failed', 'uncertain')",
                params![row.calendar_id, row.uid],
            )?)
        })?;
        if updated == 0 {
            return Err(Error::Invalid(
                "This invitation is not awaiting a retry".into(),
            ));
        }
        self.private_invites_wake.notify_one();
        self.emit(EngineEvent::OutboxChanged);
        notify(self, vec![row.calendar_id]);
        Ok(())
    }

    pub(crate) fn retry_private_outbox(&self, outbox_id: i64) -> Result<()> {
        let calendar_id = self.db.write(|tx| {
            Ok(tx.query_row(
                "UPDATE private_caldav_invites SET state = 'pending', error = NULL
                 WHERE id = -? AND state IN ('pending', 'failed', 'uncertain') RETURNING calendar_id",
                [outbox_id], |row| row.get(0),
            ).optional()?)
        })?.ok_or_else(|| Error::Invalid("This invitation is no longer waiting to be sent".into()))?;
        notify(self, vec![calendar_id]);
        self.private_invites_wake.notify_one();
        self.emit(EngineEvent::OutboxChanged);
        Ok(())
    }

    pub(crate) fn discard_private_outbox(&self, outbox_id: i64) -> Result<()> {
        let calendar_id = self.db.write(|tx| {
            Ok(tx.query_row(
                "DELETE FROM private_caldav_invites
                 WHERE id = -? AND state IN ('pending', 'failed', 'uncertain') RETURNING calendar_id",
                [outbox_id], |row| row.get(0),
            ).optional()?)
        })?.ok_or_else(|| Error::Invalid("This invitation is no longer waiting to be sent".into()))?;
        notify(self, vec![calendar_id]);
        self.emit(EngineEvent::OutboxChanged);
        Ok(())
    }
}

pub(crate) fn list_private_outbox(db: &Connection) -> Result<Vec<OutboxItem>> {
    let mut stmt = db.prepare(
        "SELECT id, mime, recipients, created_at, state, error FROM private_caldav_invites
         WHERE state IN ('pending', 'sending', 'failed', 'uncertain') ORDER BY id",
    )?;
    let mut rows = stmt.query([])?;
    let mut items = Vec::new();
    let parser = mail_parser::MessageParser::new();
    while let Some(row) = rows.next()? {
        let mime: Vec<u8> = row.get(1)?;
        let recipients: String = row.get(2)?;
        let state: String = row.get(4)?;
        items.push(OutboxItem {
            id: -row.get::<_, i64>(0)?,
            account_id: 0,
            subject: parser
                .parse_headers(&mime)
                .and_then(|message| message.subject().map(str::to_owned))
                .unwrap_or_default(),
            to: serde_json::from_str::<Vec<String>>(&recipients)?
                .into_iter()
                .map(|email| Address::new(None, email))
                .collect(),
            send_at: row.get(3)?,
            state: if state == "pending" {
                "queued".into()
            } else {
                state
            },
            error: row.get(5)?,
        });
    }
    Ok(items)
}

fn enqueue(
    tx: &rusqlite::Transaction<'_>,
    calendar_id: i64,
    uid: &str,
    mail: &crate::compose::Rendered,
    state: &str,
) -> Result<i64> {
    tx.execute(
        "INSERT INTO private_caldav_invites (calendar_id, uid, mime, sender, recipients, state, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
        params![calendar_id, uid, mail.mime, mail.envelope_from, serde_json::to_string(&mail.recipients)?, state, crate::db::now_ms()],
    )?;
    Ok(tx.last_insert_rowid())
}

fn wake_delivery(engine: &Engine) {
    engine.private_invites_wake.notify_one();
    engine.emit(EngineEvent::OutboxChanged);
}

async fn smtp_route(
    engine: &Engine,
    source: &PrivateCaldav,
    config: &PrivateSmtp,
    password: Option<&str>,
) -> Result<(ServerConfig, SmtpAuth, Option<i64>)> {
    let email = source
        .email
        .as_deref()
        .ok_or_else(|| Error::Invalid("Set an organizer email before configuring SMTP".into()))?;
    let (server, auth, refresh_account) = match config {
        PrivateSmtp::Account { account_id } => {
            let account = engine.account_row(*account_id)?;
            if !account.enabled
                || !matches!(account.kind, AccountKind::Imap | AccountKind::Gmail)
                || !account.email.eq_ignore_ascii_case(email)
            {
                return Err(Error::Invalid(
                    "Choose an enabled SMTP account with the calendar's email address".into(),
                ));
            }
            let server = account
                .config
                .smtp
                .clone()
                .ok_or_else(|| Error::Invalid("No outgoing SMTP server configured".into()))?;
            let auth = super::outbox::smtp_auth(engine, &account, &server, false).await?;
            (
                server,
                auth,
                (account.config.auth != crate::model::AuthMethod::Password).then_some(*account_id),
            )
        }
        PrivateSmtp::Server { server, .. } => {
            let password = match password {
                Some(password) => Some(password.to_owned()),
                None => engine.secrets.get(&smtp_key(&source.id)).await?,
            }
            .filter(|password| !password.is_empty())
            .ok_or_else(|| Error::Auth("SMTP password missing".into()))?;
            let mut server = server.clone();
            server.host = server.host.trim().to_owned();
            let user = if server.username.trim().is_empty() {
                email.to_owned()
            } else {
                server.username.trim().to_owned()
            };
            (server, SmtpAuth::Password { user, password }, None)
        }
    };
    if server.host.is_empty() || server.port == 0 || server.security == Security::None {
        return Err(Error::Invalid(
            "SMTP requires a server, port and TLS or STARTTLS".into(),
        ));
    }
    Ok((server, auth, refresh_account))
}

pub(crate) async fn create_event(
    engine: &Engine,
    cal: &CalendarRow,
    event: &envelope_ical::Event,
    send_invites: bool,
) -> Result<i64> {
    let source_id = cal
        .private_caldav_id
        .as_deref()
        .ok_or_else(|| Error::Invalid("Not a private calendar".into()))?;
    let source = engine.private_caldav(source_id)?;
    let client = connected_client(engine, source_id).await?;
    create_on_server(engine, cal, event, send_invites, &source, &client).await
}

pub(super) async fn create_after_split(
    engine: &Engine,
    cal: &CalendarRow,
    old: &EventRow,
    event: &Event,
) -> Result<()> {
    let source_id = cal
        .private_caldav_id
        .as_deref()
        .ok_or_else(|| Error::Invalid("Not a private calendar".into()))?;
    let source = engine.private_caldav(source_id)?;
    let client = connected_client(engine, source_id).await?;
    let send = scheduling_of(old) != Some(ClientScheduling::None)
        && (source.smtp.is_some() || cal.auto_schedules);
    create_on_server(engine, cal, event, send, &source, &client).await?;
    Ok(())
}

fn scheduling_of(row: &EventRow) -> Option<ClientScheduling> {
    row.raw
        .as_deref()
        .and_then(|raw| envelope_ical::mutate::client_scheduling(raw, &row.uid))
}

fn organizer_email<'a>(source: &'a PrivateCaldav, event: &Event) -> Option<&'a str> {
    source.email.as_deref().filter(|email| {
        event
            .organizer
            .as_ref()
            .is_some_and(|organizer| organizer.email.eq_ignore_ascii_case(email))
            && event
                .attendees
                .iter()
                .any(|attendee| !attendee.email.eq_ignore_ascii_case(email))
    })
}

async fn change_notification(
    engine: &Engine,
    cal: &CalendarRow,
    client: &DavClient,
    old: &EventRow,
    event: &Event,
    method: &str,
    recurrence_id: Option<&EventTime>,
) -> Result<(Option<crate::compose::Rendered>, Option<ClientScheduling>)> {
    let scheduling = scheduling_of(old);
    if scheduling == Some(ClientScheduling::None) {
        return Ok((None, scheduling));
    }
    let source_id = cal
        .private_caldav_id
        .as_deref()
        .ok_or_else(|| Error::Invalid("Not a private calendar".into()))?;
    let source = engine.private_caldav(source_id)?;
    let Some(email) = organizer_email(&source, event).filter(|_| source.smtp.is_some()) else {
        return Ok((None, scheduling));
    };
    if scheduling.is_none()
        && client
            .auto_schedules(&cal.remote_id)
            .await
            .map_err(dav_err)?
    {
        return Ok((None, None));
    }
    let name = source.sender_name(engine);
    let mail = invitation_message(email, name.as_deref(), event, method, recurrence_id)?
        .as_ref()
        .map(crate::compose::render)
        .transpose()?;
    Ok((mail, Some(ClientScheduling::Client)))
}

/// Updates a CalDAV resource, then stores it and queues the notice together.
pub(super) async fn write_change(
    engine: &Engine,
    cal: &CalendarRow,
    client: &DavClient,
    old: &EventRow,
    href: &str,
    ics: String,
    condition: envelope_dav::Precondition,
    event: &Event,
    cancelled_occurrence: Option<&EventTime>,
) -> Result<()> {
    let method = if cancelled_occurrence.is_some() {
        "CANCEL"
    } else {
        "REQUEST"
    };
    let (mail, scheduling) = change_notification(
        engine,
        cal,
        client,
        old,
        event,
        method,
        cancelled_occurrence,
    )
    .await?;
    let ics = match scheduling {
        Some(agent) => envelope_ical::mutate::set_client_scheduling(&ics, &old.uid, agent)
            .map_err(|error| Error::Other(error.to_string()))?,
        None => ics,
    };
    let etag = client.put(href, &ics, condition).await.map_err(dav_err)?;
    engine.db.write(|tx| {
        store_ics_in(tx, cal.id, href, etag.as_deref(), &ics)?;
        if let Some(mail) = &mail {
            enqueue(tx, cal.id, &old.uid, mail, "pending")?;
        }
        Ok(())
    })?;
    if mail.is_some() {
        wake_delivery(engine);
    }
    Ok(())
}

/// The cancellation remains in the Outbox even after its event has gone away.
pub(super) async fn delete_resource(
    engine: &Engine,
    cal: &CalendarRow,
    client: &DavClient,
    row: &EventRow,
    href: &str,
) -> Result<()> {
    let (mail, _) =
        change_notification(engine, cal, client, row, &row.event, "CANCEL", None).await?;
    client
        .delete(href, row.etag.as_deref())
        .await
        .map_err(dav_err)?;
    engine.db.write(|tx| {
        cdb::delete_by_remote(tx, cal.id, href)?;
        if let Some(mail) = &mail {
            enqueue(tx, cal.id, &row.uid, mail, "pending")?;
        }
        Ok(())
    })?;
    if mail.is_some() {
        wake_delivery(engine);
    }
    Ok(())
}

async fn create_on_server(
    engine: &Engine,
    cal: &CalendarRow,
    event: &envelope_ical::Event,
    send_invites: bool,
    source: &PrivateCaldav,
    client: &DavClient,
) -> Result<i64> {
    let organizer = organizer_email(source, event);
    let mut rendered = None;
    let mut scheduling = None;
    if let Some(email) = organizer.filter(|_| send_invites) {
        let server_sends = client
            .auto_schedules(&cal.remote_id)
            .await
            .map_err(dav_err)?;
        if server_sends != cal.auto_schedules {
            engine.db.write(|tx| {
                tx.execute(
                    "UPDATE calendars SET auto_schedules = ? WHERE id = ?",
                    params![server_sends, cal.id],
                )?;
                Ok(())
            })?;
            notify(engine, vec![cal.id]);
        }
        if !server_sends {
            if source.smtp.is_none() {
                return Err(Error::Invalid(
                    "Configure SMTP for this CalDAV connection before sending invitations".into(),
                ));
            }
            let name = event
                .organizer
                .as_ref()
                .and_then(|organizer| organizer.name.as_deref());
            rendered = invitation_message(email, name, event, "REQUEST", None)?
                .as_ref()
                .map(crate::compose::render)
                .transpose()?;
            scheduling = Some(envelope_ical::mutate::ClientScheduling::Client);
        }
    } else if organizer.is_some() {
        scheduling = Some(envelope_ical::mutate::ClientScheduling::None);
    }
    let ics = match scheduling {
        Some(agent) => envelope_ical::mutate::create_calendar_with_scheduling(event, agent),
        None => envelope_ical::create_calendar(event),
    }
    .map_err(|e| Error::Other(e.to_string()))?;
    let href = envelope_dav::object_href(
        &cal.remote_id,
        &event.uid,
        envelope_dav::ObjectKind::Calendar,
    )
    .map_err(dav_err)?;
    let invite_id = if let Some(mail) = &rendered {
        // Record the invitation before contacting CalDAV. After an interruption it
        // only becomes sendable once sync has actually found the saved event.
        Some(
            engine
                .db
                .write(|tx| enqueue(tx, cal.id, &event.uid, mail, "awaiting_event"))?,
        )
    } else {
        None
    };
    let saved = client
        .put(&href, &ics, envelope_dav::Precondition::IfNoneMatch)
        .await
        .map_err(dav_err);
    let etag = match saved {
        Ok(etag) => etag,
        Err(error) => {
            if let Some(invite_id) = invite_id
                && !matches!(error, Error::Network(_))
            {
                engine.db.write(|tx| {
                    tx.execute(
                        "DELETE FROM private_caldav_invites WHERE id = ?",
                        [invite_id],
                    )?;
                    Ok(())
                })?;
            }
            return Err(error);
        }
    };
    let id = engine.db.write(|tx| {
        let id = crate::calendar::store_event_in(
            tx,
            cal.id,
            event,
            Some(&href),
            etag.as_deref(),
            Some(&ics),
            None,
            false,
        )?;
        if let Some(invite_id) = invite_id {
            tx.execute(
                "UPDATE private_caldav_invites SET state = 'pending' WHERE id = ?",
                [invite_id],
            )?;
        }
        Ok(id)
    })?;
    if invite_id.is_some() {
        wake_delivery(engine);
    }
    Ok(id)
}

struct PendingInvitation {
    id: i64,
    source_id: String,
    calendar_id: i64,
    mime: Vec<u8>,
    from: String,
    recipients: String,
}

fn has_imap_mailbox(account: &mail::AccountRow) -> bool {
    matches!(account.kind, AccountKind::Imap | AccountKind::Gmail) && account.config.imap.is_some()
}

fn queue_invitation_copy(
    tx: &rusqlite::Transaction<'_>,
    invite: &PendingInvitation,
    config: &PrivateSmtp,
) -> Result<Option<i64>> {
    let (id, dedicated) = match config {
        PrivateSmtp::Account { account_id } => (*account_id, None),
        PrivateSmtp::Server {
            server,
            sent_account_id: Some(id),
            ..
        } => (*id, Some(server)),
        PrivateSmtp::Server {
            sent_account_id: None,
            ..
        } => return Ok(None),
    };
    let account = match mail::get_account(tx, id) {
        Ok(account) => account,
        Err(Error::NotFound(_)) => return Ok(None),
        Err(error) => return Err(error),
    };
    if !has_imap_mailbox(&account) {
        return Ok(None);
    }
    let same_submission = dedicated.is_none_or(|server| {
        account.email.eq_ignore_ascii_case(&invite.from)
            && account.config.smtp.as_ref().is_some_and(|smtp| {
                smtp.host.trim().eq_ignore_ascii_case(server.host.trim())
                    && smtp.port == server.port
                    && smtp.security == server.security
            })
    });
    if same_submission && !super::outbox::saves_sent_copy(&account) {
        return Ok(None);
    }
    let parsed = mail_parser::MessageParser::new()
        .parse_headers(&invite.mime)
        .as_ref()
        .map(crate::mime::meta_from_message)
        .unwrap_or_default();
    let meta = misc::OutboxMeta {
        from: invite.from.clone(),
        recipients: serde_json::from_str(&invite.recipients)?,
        to: parsed.to,
        subject: parsed.subject,
        message_id: parsed.message_id.unwrap_or_default(),
        ..Default::default()
    };
    let outbox_id = misc::outbox_add(tx, id, None, &invite.mime, &meta, now_ms())?;
    super::outbox::queue_sent_copy(tx, id, outbox_id)?;
    Ok(Some(id))
}

fn record_delivered_invitation(
    tx: &rusqlite::Transaction<'_>,
    invite: &PendingInvitation,
    config: &PrivateSmtp,
) -> Result<Option<i64>> {
    let changed = tx.execute(
        "UPDATE private_caldav_invites SET state = 'sent', mime = x'', recipients = '[]', error = NULL
         WHERE id = ? AND state = 'sending'",
        [invite.id],
    )?;
    if changed == 0 {
        return Ok(None);
    }
    queue_invitation_copy(tx, invite, config)
}

async fn send_one(engine: &Engine) -> Result<bool> {
    let _guard = engine.private_caldav_lock.lock().await;
    let Some(invite) = engine.db.write(|tx| {
        tx.execute(
            "UPDATE private_caldav_invites AS i SET state = 'pending'
             WHERE state = 'awaiting_event'
             AND EXISTS (SELECT 1 FROM events e WHERE e.calendar_id = i.calendar_id AND e.uid = i.uid)",
            [],
        )?;
        let invite = tx.query_row(
            "SELECT c.private_caldav_id, i.calendar_id, i.id, i.mime, i.sender, i.recipients
             FROM private_caldav_invites i JOIN calendars c ON c.id = i.calendar_id
             WHERE i.state = 'pending' ORDER BY i.id LIMIT 1",
            [], |row| Ok(PendingInvitation {
                source_id: row.get(0)?, calendar_id: row.get(1)?, id: row.get(2)?,
                mime: row.get(3)?, from: row.get(4)?, recipients: row.get(5)?,
            }),
        ).optional()?;
        if let Some(invite) = &invite {
            tx.execute("UPDATE private_caldav_invites SET state = 'sending' WHERE id = ?", [invite.id])?;
        }
        Ok(invite)
    })? else {
        return Ok(false);
    };
    engine.emit(EngineEvent::OutboxChanged);
    let result = async {
        let source = engine.private_caldav(&invite.source_id)?;
        if !source
            .email
            .as_deref()
            .is_some_and(|email| email.eq_ignore_ascii_case(&invite.from))
        {
            return Err(Error::Invalid(
                "The invitation's sender no longer matches the organizer email".into(),
            ));
        }
        let config = source
            .smtp
            .as_ref()
            .ok_or_else(|| Error::Invalid("No SMTP server configured".into()))?;
        let (server, auth, refresh_account) = smtp_route(engine, &source, config, None).await?;
        let recipients: Vec<String> = serde_json::from_str(&invite.recipients)?;
        let mut result = smtp::send(
            &server,
            &auth,
            false,
            &invite.from,
            &recipients,
            &invite.mime,
        )
        .await;
        if let (Err(error), Some(account_id)) = (&result, refresh_account)
            && error.is_auth()
        {
            let account = engine.account_row(account_id)?;
            let auth = super::outbox::smtp_auth(engine, &account, &server, true).await?;
            result = smtp::send(
                &server,
                &auth,
                false,
                &invite.from,
                &recipients,
                &invite.mime,
            )
            .await;
        }
        result?;
        Ok(config.clone())
    }
    .await;
    let copy_account = engine.db.write(|tx| match &result {
        Err(error) => {
            tx.execute(
                "UPDATE private_caldav_invites SET state = ?, error = ? WHERE id = ?",
                params![
                    if matches!(error, Error::Network(_)) {
                        "uncertain"
                    } else {
                        "failed"
                    },
                    error.to_string(),
                    invite.id
                ],
            )?;
            Ok(None)
        }
        Ok(config) => record_delivered_invitation(tx, &invite, config),
    })?;
    if let Some(account_id) = copy_account {
        engine.wake(account_id);
    }
    if let Err(error) = result {
        engine.emit(EngineEvent::SendFailed {
            outbox_id: -invite.id,
            error: error.to_string(),
            retrying: false,
        });
    }
    engine.emit(EngineEvent::OutboxChanged);
    notify(engine, vec![invite.calendar_id]);
    Ok(true)
}

pub(crate) fn spawn_invites(engine: Engine) {
    tokio::spawn(async move {
        // SMTP acceptance may have happened before an interrupted send was recorded.
        let recovered = engine.db.write(|tx| {
            tx.execute(
                "UPDATE private_caldav_invites SET state = 'uncertain' WHERE state = 'sending'",
                [],
            )?;
            Ok(())
        });
        if let Err(error) = recovered {
            tracing::warn!("recovering private CalDAV invitations: {error}");
        }
        while !engine.shutdown.is_cancelled() {
            match send_one(&engine).await {
                Ok(true) if !engine.shutdown.is_cancelled() => continue,
                Err(error) => tracing::warn!("private CalDAV invitation queue: {error}"),
                _ => {}
            }
            tokio::select! {
                _ = engine.shutdown.cancelled() => return,
                _ = engine.private_invites_wake.notified() => {},
                _ = tokio::time::sleep(Duration::from_secs(60)) => {},
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calendar::EventInput;
    use crate::engine::{EventSink, Paths};
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    struct NoEvents;

    impl EventSink for NoEvents {
        fn emit(&self, _: EngineEvent) {}
    }

    #[test]
    fn delivered_invitations_queue_only_a_sent_copy() {
        let db = crate::db::Db::open(std::path::Path::new(":memory:")).unwrap();
        db.write(|tx| {
            let smtp = ServerConfig { host: "smtp.example.test".into(), port: 465, ..Default::default() };
            let config = crate::model::AccountConfig {
                imap: Some(ServerConfig::default()),
                smtp: Some(smtp.clone()),
                ..Default::default()
            };
            let organizer = "organizer@example.test";
            let account = mail::insert_account(tx, AccountKind::Imap, "generic", organizer, "Organizer", "#000", &config)?;
            let gmail = mail::insert_account(tx, AccountKind::Gmail, "gmail", organizer, "Organizer", "#000", &config)?;
            tx.execute(
                "INSERT INTO calendars (kind, remote_id, name, color) VALUES ('local', 'test', 'Test', '#000')",
                [],
            )?;
            let calendar_id = tx.last_insert_rowid();
            let mime = b"From: Organizer <organizer@example.test>\r\nTo: guest@example.test\r\nSubject: Cancelled: Review\r\nMessage-ID: <invite@example.test>\r\n\r\nCancellation";
            tx.execute(
                "INSERT INTO private_caldav_invites (calendar_id, uid, mime, sender, recipients, state)
                 VALUES (?, 'event', ?, ?, '[\"guest@example.test\"]', 'sending')",
                params![calendar_id, mime.as_slice(), organizer],
            )?;
            let invite = PendingInvitation {
                id: tx.last_insert_rowid(), source_id: "source".into(), calendar_id,
                mime: mime.to_vec(), from: organizer.into(), recipients: r#"["guest@example.test"]"#.into(),
            };
            let route = PrivateSmtp::Account { account_id: account };
            assert_eq!(record_delivered_invitation(tx, &invite, &route)?, Some(account));
            assert_eq!(record_delivered_invitation(tx, &invite, &route)?, None);
            assert_eq!(queue_invitation_copy(tx, &invite, &PrivateSmtp::Account { account_id: gmail })?, None);
            assert_eq!(queue_invitation_copy(tx, &invite, &PrivateSmtp::Server {
                server: smtp.clone(), sender_name: None, sent_account_id: Some(gmail),
            })?, None);
            assert_eq!(queue_invitation_copy(tx, &invite, &PrivateSmtp::Server {
                server: ServerConfig { host: "relay.example.test".into(), ..smtp },
                sender_name: None, sent_account_id: Some(gmail),
            })?, Some(gmail));
            let ops = misc::queued_ops(tx, account)?;
            let [misc::PendingOp::AppendSent { outbox_id }] = ops.as_slice() else {
                panic!("expected exactly one Sent copy");
            };
            let copy = misc::outbox_get(tx, *outbox_id)?.unwrap();
            assert_eq!(copy.state, "sent");
            assert_eq!(copy.mime, mime);
            assert_eq!(copy.meta.message_id, "invite@example.test");
            assert!(misc::outbox_due(tx, now_ms())?.is_empty());
            Ok(())
        }).unwrap();
    }

    #[tokio::test]
    async fn caldav_save_and_smtp_retry_have_independent_outcomes() {
        let dir =
            std::env::temp_dir().join(format!("envelope-private-caldav-{}", uuid::Uuid::new_v4()));
        let engine = Engine::start(
            Paths {
                data: dir.join("data"),
                cache: dir.join("cache"),
            },
            NoEvents,
        )
        .unwrap();
        engine.shutdown(); // Drive the queue explicitly so outcomes can be inspected between attempts.
        let server = MockServer::start().await;
        Mock::given(method("OPTIONS"))
            .and(path("/calendar/"))
            .respond_with(ResponseTemplate::new(200).insert_header("DAV", "1, calendar-access"))
            .mount(&server)
            .await;
        let client = DavClient::builder(&server.uri())
            .same_origin_only()
            .build()
            .unwrap();
        let source_id = "test";
        let smtp = PrivateSmtp::Account { account_id: 999 };
        let calendar_id = engine.db.write(|tx| {
            // Without an SMTP server the send fails, but the name still comes from the account.
            tx.execute(
                "INSERT INTO accounts (id, kind, provider, email, name, color, config, enabled, created_at)
                 VALUES (999, 'imap', 'generic', 'organizer@example.test', 'María Example', '#000000', '{}', 1, 0)",
                [],
            )?;
            tx.execute("INSERT INTO private_caldav (id, url, username, organizer_email, smtp) VALUES (?, ?, ?, ?, ?)",
                params![source_id, server.uri(), "calendar-user", "organizer@example.test", serde_json::to_string(&smtp)?])?;
            tx.execute(
                "INSERT INTO calendars (kind, private_caldav_id, remote_id, name, color) VALUES ('caldav', ?, ?, 'Work', '#000000')",
                params![source_id, format!("{}/calendar/", server.uri())],
            )?;
            Ok(tx.last_insert_rowid())
        }).unwrap();
        let cal = engine
            .db
            .read(|db| cdb::get_calendar(db, calendar_id))
            .unwrap();
        let source = engine.private_caldav(source_id).unwrap();
        let input: EventInput = serde_json::from_value(serde_json::json!({
            "calendarId": calendar_id,
            "summary": "Review",
            "allDay": true,
            "startDate": "2026-12-20",
            "endDate": "2026-12-21",
            "attendees": [{"email": "guest@example.test", "name": null}]
        }))
        .unwrap();
        let event = engine.event_from_input(&input, None, &cal).unwrap();
        assert_eq!(source.username, "calendar-user");
        assert_eq!(
            event.organizer.as_ref().unwrap().email,
            "organizer@example.test"
        );
        assert_eq!(
            event.organizer.as_ref().unwrap().name.as_deref(),
            Some("María Example")
        );

        assert!(
            create_on_server(&engine, &cal, &event, true, &source, &client)
                .await
                .is_err()
        );
        assert!(
            engine
                .private_invitation_status(cal.id, &event.uid)
                .unwrap()
                .is_none()
        );
        assert!(
            engine
                .db
                .read(|db| cdb::rows_by_uid(db, &event.uid))
                .unwrap()
                .is_empty()
        );

        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(201).insert_header("ETag", "\"1\""))
            .mount(&server)
            .await;
        let saved_id = create_on_server(&engine, &cal, &event, true, &source, &client)
            .await
            .unwrap();
        let (mime, sender, recipients) = engine
            .db
            .read(|db| {
                Ok(db.query_row(
                    "SELECT mime, sender, recipients FROM private_caldav_invites",
                    [],
                    |row| {
                        Ok((
                            row.get::<_, Vec<u8>>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                        ))
                    },
                )?)
            })
            .unwrap();
        let text = String::from_utf8(mime.clone()).unwrap();
        assert!(text.contains("text/calendar"));
        assert!(text.contains("method=REQUEST") || text.contains("method=\"REQUEST\""));
        let (meta, _) = crate::mime::parse_full(&mime).unwrap();
        let from = meta.from.unwrap();
        assert_eq!(from.name.as_deref(), Some("María Example"));
        assert_eq!(from.email, "organizer@example.test");
        assert_eq!(sender, "organizer@example.test");
        assert_eq!(recipients, r#"["guest@example.test"]"#);
        // A restart after CalDAV committed can recover delivery once sync sees the event.
        engine
            .db
            .write(|tx| {
                tx.execute(
                    "UPDATE private_caldav_invites SET state = 'awaiting_event'",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(send_one(&engine).await.unwrap());
        assert_eq!(
            engine
                .private_invitation_status(cal.id, &event.uid)
                .unwrap()
                .unwrap()
                .state,
            "failed"
        );
        engine.retry_private_invitation(saved_id).unwrap();
        let queued_mime = engine
            .db
            .read(|db| {
                Ok(db.query_row(
                    "SELECT mime FROM private_caldav_invites WHERE state = 'pending'",
                    [],
                    |row| row.get::<_, Vec<u8>>(0),
                )?)
            })
            .unwrap();
        assert_eq!(queued_mime, mime);
        assert_eq!(
            server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .filter(|r| r.method.as_str() == "PUT")
                .count(),
            2
        );

        let mut solo = engine.event_from_input(&input, None, &cal).unwrap();
        solo.attendees.clear();
        solo.organizer = None;
        create_on_server(&engine, &cal, &solo, true, &source, &client)
            .await
            .unwrap();
        assert!(
            engine
                .private_invitation_status(cal.id, &solo.uid)
                .unwrap()
                .is_none()
        );

        let old = engine.db.read(|db| cdb::get_event(db, saved_id)).unwrap();
        let href = old.remote_id.as_deref().unwrap();
        let mut updated = old.event.clone();
        updated.summary = "Updated review".into();
        updated.sequence += 1;
        let ics = envelope_ical::upsert_event(old.raw.as_deref().unwrap(), &updated).unwrap();
        let reject_update = Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(412))
            .with_priority(1)
            .mount_as_scoped(&server)
            .await;
        assert!(
            write_change(
                &engine,
                &cal,
                &client,
                &old,
                href,
                ics.clone(),
                envelope_dav::Precondition::None,
                &updated,
                None,
            )
            .await
            .is_err()
        );
        assert_eq!(engine.outbox().unwrap().len(), 1);
        drop(reject_update);
        server.reset().await;
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(204).insert_header("ETag", "\"2\""))
            .mount(&server)
            .await;
        write_change(
            &engine,
            &cal,
            &client,
            &old,
            href,
            ics,
            envelope_dav::Precondition::None,
            &updated,
            None,
        )
        .await
        .unwrap();
        let updated_row = engine
            .db
            .read(|db| Ok(cdb::rows_by_uid(db, &old.uid)?.remove(0)))
            .unwrap();
        assert_eq!(engine.outbox().unwrap().len(), 2);
        assert!(
            delete_resource(&engine, &cal, &client, &updated_row, href)
                .await
                .is_err()
        );
        assert_eq!(engine.outbox().unwrap().len(), 2);
        Mock::given(method("DELETE"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        delete_resource(&engine, &cal, &client, &updated_row, href)
            .await
            .unwrap();
        assert!(
            engine
                .db
                .read(|db| cdb::rows_by_uid(db, &old.uid))
                .unwrap()
                .is_empty()
        );
        let items = engine.outbox().unwrap();
        assert_eq!(items.len(), 3);
        let cancel = items
            .iter()
            .find(|item| item.subject.starts_with("Cancelled: Updated review"))
            .unwrap();
        let messages: Vec<(String, Event)> = engine
            .db
            .read(|db| {
                let mut stmt = db
                    .prepare("SELECT mime FROM private_caldav_invites WHERE uid = ? ORDER BY id")?;
                let raws = stmt
                    .query_map([&old.uid], |row| row.get::<_, Vec<u8>>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(raws
                    .iter()
                    .map(|mime| {
                        let (_, body) = crate::mime::parse_full(mime).unwrap();
                        let (method, ics) = body.calendar.unwrap();
                        (
                            method,
                            envelope_ical::parse_itip(&ics).unwrap().events.remove(0),
                        )
                    })
                    .collect())
            })
            .unwrap();
        assert_eq!(
            messages
                .iter()
                .map(|(method, _)| method.as_str())
                .collect::<Vec<_>>(),
            ["REQUEST", "REQUEST", "CANCEL"]
        );
        assert!(messages.iter().all(|(_, event)| event.uid == old.uid));
        assert_eq!(messages[1].1.sequence, old.event.sequence + 1);
        assert_eq!(messages[2].1.sequence, old.event.sequence + 2);
        assert_eq!(messages[2].1.status, envelope_ical::EventStatus::Cancelled);
        engine.retry_send(cancel.id).unwrap();
        assert_eq!(engine.outbox().unwrap().len(), 3);

        engine
            .db
            .write(|tx| {
                tx.execute("DELETE FROM private_caldav WHERE id = ?", [source_id])?;
                Ok(())
            })
            .unwrap();
        assert!(engine.db.read(|db| cdb::get_calendar(db, cal.id)).is_err());
        assert!(
            engine
                .private_invitation_status(cal.id, &event.uid)
                .unwrap()
                .is_none()
        );
        drop(engine);
        // The temporary directory belongs to this test alone.
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn discovery_rejects_bad_credentials_and_exposes_calendar_permissions() {
        assert!(super::client("https://dav.example.test", "calendar-user", "secret").is_ok());
        let server = MockServer::start().await;
        Mock::given(method("PROPFIND"))
            .and(path("/calendar/"))
            .respond_with(
                ResponseTemplate::new(401)
                    .insert_header("WWW-Authenticate", "Basic realm=\"CalDAV\""),
            )
            .mount(&server)
            .await;
        let client = DavClient::builder(&format!("{}/calendar/", server.uri()))
            .same_origin_only()
            .auth(envelope_dav::Auth::basic("calendar-user", "secret"))
            .build()
            .unwrap();
        assert!(discover(&client).await.is_err_and(|error| error.is_auth()));
        server.reset().await;
        Mock::given(method("PROPFIND")).and(path("/calendar/"))
            .and(header("authorization", "Basic Y2FsZW5kYXItdXNlcjpzZWNyZXQ="))
            .respond_with(ResponseTemplate::new(207).set_body_string(r#"
                <d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
                  <d:response><d:href>/calendar/</d:href><d:propstat><d:prop>
                    <d:resourcetype><d:collection/><c:calendar/></d:resourcetype>
                    <d:displayname>Private calendar</d:displayname>
                    <d:current-user-privilege-set><d:privilege><d:read/></d:privilege></d:current-user-privilege-set>
                  </d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
                </d:multistatus>"#))
            .mount(&server).await;
        let found = discover(&client).await.unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(calendar_name(&found[0]), "Private calendar");
        assert!(found[0].read_only);
    }

    /// Optional round-trip with seeded Radicale and an authenticated local SMTP sink.
    #[tokio::test]
    async fn live_private_caldav_and_smtp() {
        let Ok(url) = std::env::var("ENVELOPE_TEST_PRIVATE_CALDAV_URL") else {
            return;
        };
        let host = std::env::var("ENVELOPE_TEST_PRIVATE_SMTP_HOST").unwrap();
        let port = std::env::var("ENVELOPE_TEST_PRIVATE_SMTP_PORT")
            .unwrap()
            .parse()
            .unwrap();
        let dir =
            std::env::temp_dir().join(format!("envelope-private-live-{}", uuid::Uuid::new_v4()));
        let paths = Paths {
            data: dir.join("data"),
            cache: dir.join("cache"),
        };
        let engine = Engine::start(paths.clone(), NoEvents).unwrap();
        let email = "private@envelope.test";
        let password = "calendar-test-password";
        assert!(
            engine
                .discover_private_caldav(&url, email, "invalid")
                .await
                .is_err_and(|e| e.is_auth())
        );
        let found = engine
            .discover_private_caldav(&url, email, password)
            .await
            .unwrap();
        let selection = vec![
            found
                .iter()
                .find(|c| c.name == "Private live")
                .unwrap()
                .href
                .clone(),
        ];
        let id = engine
            .add_private_caldav(&url, email, password, selection.clone())
            .await
            .unwrap();
        assert!(
            engine
                .add_private_caldav(&url, email, password, selection)
                .await
                .is_err()
        );
        engine
            .configure_private_caldav_smtp(
                &id,
                Some(PrivateSmtp::Server {
                    server: ServerConfig {
                        host,
                        port,
                        security: Security::StartTls,
                        username: "smtp-test".into(),
                    },
                    sender_name: Some("Private Calendar".into()),
                    sent_account_id: None,
                }),
                Some("smtp-test-password".into()),
                None,
            )
            .await
            .unwrap();
        let cal = engine
            .calendars()
            .unwrap()
            .into_iter()
            .find(|c| c.private_caldav_id.as_deref() == Some(&id))
            .unwrap();
        assert!(cal.account_id.is_none());
        let input: EventInput = serde_json::from_value(serde_json::json!({
            "calendarId": cal.id, "summary": "Private live meeting", "allDay": true,
            "startDate": "2026-12-20", "endDate": "2026-12-21",
            "attendees": [{"email": "guest@envelope.test", "name": null}]
        }))
        .unwrap();
        let event_id = engine.create_event_with_invites(input, true).await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Some(status) = engine.event_detail(event_id, None).unwrap().invitation {
                    if status.state == "sent" {
                        break;
                    }
                    assert!(
                        matches!(status.state.as_str(), "pending" | "sending"),
                        "{status:?}"
                    );
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        engine.refresh_private_caldav(cal.id).await.unwrap();
        engine.shutdown();
        drop(engine);
        let reopened = Engine::start(paths, NoEvents).unwrap();
        assert_eq!(
            reopened
                .event_detail(event_id, None)
                .unwrap()
                .my_email
                .as_deref(),
            Some(email)
        );
        reopened
            .change_private_caldav_password(&id, password)
            .await
            .unwrap();
        reopened.disconnect_private_caldav(&id).await.unwrap();
        assert!(reopened.event_detail(event_id, None).is_err());
        reopened.shutdown();
        drop(reopened);
        let _ = std::fs::remove_dir_all(dir);
    }
}
