//! Minimal Telegram Bot API client: alert delivery and the few methods the
//! command bot needs.

use std::{fmt, time::Duration};

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};

const API_BASE: &str = "https://api.telegram.org";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_ATTEMPTS: u32 = 3;
const NETWORK_RETRY_DELAY: Duration = Duration::from_secs(2);
const MAX_RETRY_AFTER_SECS: u64 = 60;

#[derive(Debug, thiserror::Error)]
pub enum TelegramError {
    #[error("bot token is malformed (expected the '123456:ABC...' token issued by @BotFather)")]
    InvalidToken,
    #[error("chat id is malformed (expected a numeric id such as 123456789 or -1001234567890, or @channelname)")]
    InvalidChatId,
    #[error("failed to initialise HTTP client: {0}")]
    Client(String),
    #[error("network error while contacting Telegram: {0}")]
    Network(String),
    #[error("Telegram rejected the request ({code}): {description}")]
    Api { code: u16, description: String },
}

/// Returns true when `token` looks like a Bot API token: `<bot id>:<secret>`.
pub fn is_valid_bot_token(token: &str) -> bool {
    let Some((id, secret)) = token.split_once(':') else {
        return false;
    };
    !id.is_empty()
        && id.bytes().all(|b| b.is_ascii_digit())
        && secret.len() >= 30
        && secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Returns true for numeric chat ids (users, groups, supergroups) and
/// `@username` references to public channels.
pub fn is_valid_chat_id(chat_id: &str) -> bool {
    if let Some(name) = chat_id.strip_prefix('@') {
        return name.len() >= 4 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    }
    let digits = chat_id.strip_prefix('-').unwrap_or(chat_id);
    !digits.is_empty() && digits.len() <= 20 && digits.bytes().all(|b| b.is_ascii_digit())
}

/// Hides the secret part of a token for display: `123456:****wxyz`.
pub fn mask_token(token: &str) -> String {
    if token.is_empty() {
        return String::new();
    }
    match token.split_once(':') {
        Some((id, secret)) if secret.chars().count() > 8 && id.len() <= 20 => {
            // Work on chars, not bytes: the value may come from a hand-edited
            // config file and must never panic on a UTF-8 boundary.
            let tail: String = secret.chars().skip(secret.chars().count() - 4).collect();
            format!("{id}:****{tail}")
        }
        _ => "****".to_owned(),
    }
}

// --- Bot API types (only the fields StolasEDR uses) -----------------------

#[derive(Debug, Clone, Deserialize)]
pub struct Update {
    pub update_id: i64,
    pub message: Option<Message>,
    pub callback_query: Option<CallbackQuery>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Message {
    pub message_id: i64,
    pub from: Option<User>,
    pub chat: Chat,
    pub text: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct User {
    pub id: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Chat {
    pub id: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CallbackQuery {
    pub id: String,
    pub from: User,
    pub message: Option<Message>,
    pub data: Option<String>,
}

/// Inline keyboard attached to a message.
#[derive(Debug, Clone, Serialize)]
pub struct InlineKeyboard {
    pub inline_keyboard: Vec<Vec<InlineButton>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InlineButton {
    pub text: String,
    pub callback_data: String,
}

impl InlineKeyboard {
    /// A single row of buttons given as `(label, callback data)` pairs.
    pub fn row(buttons: &[(&str, &str)]) -> Self {
        Self {
            inline_keyboard: vec![buttons
                .iter()
                .map(|(text, data)| InlineButton {
                    text: (*text).to_owned(),
                    callback_data: (*data).to_owned(),
                })
                .collect()],
        }
    }
}

#[derive(Deserialize)]
struct ApiResponse<T> {
    ok: bool,
    result: Option<T>,
    error_code: Option<u16>,
    description: Option<String>,
    parameters: Option<ResponseParameters>,
}

#[derive(Deserialize)]
struct ResponseParameters {
    retry_after: Option<u64>,
}

enum Failure {
    Retry {
        after: Duration,
        error: TelegramError,
    },
    Fatal(TelegramError),
}

impl Failure {
    fn into_error(self) -> TelegramError {
        match self {
            Failure::Retry { error, .. } | Failure::Fatal(error) => error,
        }
    }
}

#[derive(Clone)]
pub struct TelegramClient {
    http: reqwest::Client,
    token: String,
    chat_id: String,
    api_base: String,
}

impl fmt::Debug for TelegramClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelegramClient")
            .field("token", &mask_token(&self.token))
            .field("chat_id", &self.chat_id)
            .finish()
    }
}

impl TelegramClient {
    pub fn new(token: &str, chat_id: &str) -> Result<Self, TelegramError> {
        Self::with_api_base(token, chat_id, API_BASE)
    }

    /// Like [`TelegramClient::new`] but against a custom API endpoint, e.g. a
    /// self-hosted Bot API server or a mock in tests.
    pub fn with_api_base(
        token: &str,
        chat_id: &str,
        api_base: &str,
    ) -> Result<Self, TelegramError> {
        let token = token.trim();
        let chat_id = chat_id.trim();
        if !is_valid_bot_token(token) {
            return Err(TelegramError::InvalidToken);
        }
        if !is_valid_chat_id(chat_id) {
            return Err(TelegramError::InvalidChatId);
        }
        let http = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .user_agent(concat!("StolasEDR/", env!("CARGO_PKG_VERSION")))
            // Keep at most one idle connection: the agent sends little traffic
            // and every pooled connection costs memory.
            .pool_max_idle_per_host(1)
            .build()
            .map_err(|e| TelegramError::Client(e.without_url().to_string()))?;
        Ok(Self {
            http,
            token: token.to_owned(),
            chat_id: chat_id.to_owned(),
            api_base: api_base.trim_end_matches('/').to_owned(),
        })
    }

    /// The configured chat, as a number when it is numeric.
    pub fn chat_id_number(&self) -> Option<i64> {
        self.chat_id.parse().ok()
    }

    /// Sends a message formatted with Telegram's HTML parse mode.
    pub async fn send_html(&self, text: &str) -> Result<(), TelegramError> {
        self.send_message(text, None).await.map(|_| ())
    }

    /// Sends an HTML message to the configured chat, optionally with buttons.
    pub async fn send_message(
        &self,
        text: &str,
        keyboard: Option<&InlineKeyboard>,
    ) -> Result<Message, TelegramError> {
        let mut payload = json!({
            "chat_id": self.chat_id,
            "text": text,
            "parse_mode": "HTML",
            "link_preview_options": { "is_disabled": true },
        });
        if let Some(keyboard) = keyboard {
            payload["reply_markup"] = json!(keyboard);
        }
        self.request("sendMessage", &payload).await
    }

    /// Replaces the text (and buttons) of a message sent by the bot.
    pub async fn edit_message(
        &self,
        message_id: i64,
        text: &str,
        keyboard: Option<&InlineKeyboard>,
    ) -> Result<(), TelegramError> {
        let mut payload = json!({
            "chat_id": self.chat_id,
            "message_id": message_id,
            "text": text,
            "parse_mode": "HTML",
            "link_preview_options": { "is_disabled": true },
        });
        if let Some(keyboard) = keyboard {
            payload["reply_markup"] = json!(keyboard);
        }
        self.request::<Value>("editMessageText", &payload)
            .await
            .map(|_| ())
    }

    pub async fn delete_message(&self, message_id: i64) -> Result<(), TelegramError> {
        let payload = json!({ "chat_id": self.chat_id, "message_id": message_id });
        self.request::<Value>("deleteMessage", &payload)
            .await
            .map(|_| ())
    }

    pub async fn answer_callback(
        &self,
        callback_id: &str,
        text: Option<&str>,
    ) -> Result<(), TelegramError> {
        let mut payload = json!({ "callback_query_id": callback_id });
        if let Some(text) = text {
            payload["text"] = json!(text);
        }
        self.request::<Value>("answerCallbackQuery", &payload)
            .await
            .map(|_| ())
    }

    /// Registers the command list shown in the Telegram client.
    pub async fn set_my_commands(&self, commands: &[(&str, &str)]) -> Result<(), TelegramError> {
        let list: Vec<Value> = commands
            .iter()
            .map(|(command, description)| json!({ "command": command, "description": description }))
            .collect();
        self.request::<Value>("setMyCommands", &json!({ "commands": list }))
            .await
            .map(|_| ())
    }

    /// Long-polls for updates. A single attempt: the caller loops.
    pub async fn get_updates(
        &self,
        offset: Option<i64>,
        timeout_secs: u64,
    ) -> Result<Vec<Update>, TelegramError> {
        let mut payload = json!({
            "timeout": timeout_secs,
            "allowed_updates": ["message", "callback_query"],
        });
        if let Some(offset) = offset {
            payload["offset"] = json!(offset);
        }
        let timeout = Duration::from_secs(timeout_secs + 10);
        self.call("getUpdates", &payload, timeout)
            .await
            .map_err(Failure::into_error)
    }

    /// Calls a method with retries for network failures, 5xx and rate limits.
    async fn request<R: DeserializeOwned>(
        &self,
        method: &str,
        payload: &Value,
    ) -> Result<R, TelegramError> {
        let mut attempt = 1;
        loop {
            match self.call(method, payload, REQUEST_TIMEOUT).await {
                Ok(result) => return Ok(result),
                Err(Failure::Retry { after, .. }) if attempt < MAX_ATTEMPTS => {
                    attempt += 1;
                    tokio::time::sleep(after).await;
                }
                Err(failure) => return Err(failure.into_error()),
            }
        }
    }

    async fn call<R: DeserializeOwned>(
        &self,
        method: &str,
        payload: &Value,
        timeout: Duration,
    ) -> Result<R, Failure> {
        // The token is part of the URL, so every error below is stripped of
        // its URL before it can reach a log or the terminal.
        let url = format!("{}/bot{}/{method}", self.api_base, self.token);

        let response = match self
            .http
            .post(&url)
            .json(payload)
            .timeout(timeout)
            .send()
            .await
        {
            Ok(response) => response,
            Err(e) => {
                return Err(Failure::Retry {
                    after: NETWORK_RETRY_DELAY,
                    error: TelegramError::Network(e.without_url().to_string()),
                })
            }
        };

        let status = response.status();
        let body: ApiResponse<R> = match response.json().await {
            Ok(body) => body,
            Err(e) => {
                let error = TelegramError::Network(format!(
                    "unexpected response (HTTP {}): {}",
                    status.as_u16(),
                    e.without_url()
                ));
                return Err(if status.is_server_error() {
                    Failure::Retry {
                        after: NETWORK_RETRY_DELAY,
                        error,
                    }
                } else {
                    Failure::Fatal(error)
                });
            }
        };

        if body.ok {
            return body.result.ok_or_else(|| {
                Failure::Fatal(TelegramError::Network("response without result".to_owned()))
            });
        }

        let code = body.error_code.unwrap_or(status.as_u16());
        let error = TelegramError::Api {
            code,
            description: body
                .description
                .unwrap_or_else(|| "no description".to_owned()),
        };

        if code == 429 {
            let secs = body
                .parameters
                .and_then(|p| p.retry_after)
                .unwrap_or(5)
                .min(MAX_RETRY_AFTER_SECS);
            Err(Failure::Retry {
                after: Duration::from_secs(secs),
                error,
            })
        } else if status.is_server_error() {
            Err(Failure::Retry {
                after: NETWORK_RETRY_DELAY,
                error,
            })
        } else {
            Err(Failure::Fatal(error))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawq";

    #[test]
    fn validates_tokens() {
        assert!(is_valid_bot_token(TOKEN));
        assert!(!is_valid_bot_token(""));
        assert!(!is_valid_bot_token("123456789"));
        assert!(!is_valid_bot_token(
            "abc:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawq"
        ));
        assert!(!is_valid_bot_token("123:short"));
        assert!(!is_valid_bot_token(
            "123:AAHdqTcvCH1vGWJxfSeofSAs0K5PAL Dsawq"
        ));
    }

    #[test]
    fn validates_chat_ids() {
        assert!(is_valid_chat_id("123456789"));
        assert!(is_valid_chat_id("-1001234567890"));
        assert!(is_valid_chat_id("@my_alerts"));
        assert!(!is_valid_chat_id(""));
        assert!(!is_valid_chat_id("-"));
        assert!(!is_valid_chat_id("@ab"));
        assert!(!is_valid_chat_id("12a45"));
    }

    #[test]
    fn masks_tokens() {
        let masked = mask_token(TOKEN);
        assert_eq!(masked, "123456789:****sawq");
        assert!(!masked.contains("AAHdq"));
        assert_eq!(mask_token("garbage"), "****");
        assert_eq!(mask_token(""), "");
    }

    #[test]
    fn client_rejects_bad_input_and_hides_token_in_debug() {
        assert!(matches!(
            TelegramClient::new("bad", "1"),
            Err(TelegramError::InvalidToken)
        ));
        assert!(matches!(
            TelegramClient::new(TOKEN, "x"),
            Err(TelegramError::InvalidChatId)
        ));
        let client = TelegramClient::new(TOKEN, "42").unwrap();
        assert!(!format!("{client:?}").contains("AAHdq"));
        assert_eq!(client.chat_id_number(), Some(42));
    }

    #[test]
    fn parses_updates() {
        let raw = r#"{"ok":true,"result":[
            {"update_id":10,"message":{"message_id":5,"from":{"id":77,"is_bot":false},"chat":{"id":77,"type":"private"},"text":"/status"}},
            {"update_id":11,"callback_query":{"id":"abc","from":{"id":77},"data":"confirm:1"}}
        ]}"#;
        let parsed: ApiResponse<Vec<Update>> = serde_json::from_str(raw).unwrap();
        let updates = parsed.result.unwrap();
        assert_eq!(updates.len(), 2);
        assert_eq!(
            updates[0].message.as_ref().unwrap().text.as_deref(),
            Some("/status")
        );
        assert_eq!(
            updates[1].callback_query.as_ref().unwrap().data.as_deref(),
            Some("confirm:1")
        );
    }

    #[test]
    fn serialises_keyboards() {
        let keyboard = InlineKeyboard::row(&[("Yes", "confirm:1"), ("No", "cancel:1")]);
        let value = json!(keyboard);
        assert_eq!(value["inline_keyboard"][0][1]["callback_data"], "cancel:1");
    }
}
