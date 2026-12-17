//! Security audit of the server configuration with a 0-100 score.
//!
//! Each check inspects one aspect of the server (SSH, firewall, exposed
//! databases, updates, accounts, integrity of system binaries, kernel
//! hardening) and returns pass, warn, fail or info with a recommendation.
//! The score starts at 100; failing checks subtract their weight, warnings
//! half of it. The audit only reads the system and changes nothing.
//!
//! Needs root for the full picture (`sshd -T`, `/etc/shadow`, firewall).

use std::{collections::BTreeMap, fs, io::Read, net::IpAddr, path::Path, process::Command};

use chrono::{DateTime, Utc};
use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};

use crate::{i18n::Language, procscan, users};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Pass,
    Warn,
    Fail,
    Info,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Weight {
    Low,
    Medium,
    High,
    Critical,
}

impl Weight {
    fn points(self) -> u32 {
        match self {
            Weight::Low => 3,
            Weight::Medium => 6,
            Weight::High => 12,
            Weight::Critical => 20,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    /// Stable identifier, e.g. `ssh_root_login`.
    pub id: String,
    pub status: Status,
    pub weight: Weight,
    pub title: String,
    pub detail: String,
    /// What to do about it; empty when the check passes.
    pub recommendation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReport {
    pub score: u8,
    /// A (best) to F.
    pub grade: String,
    pub generated_at: DateTime<Utc>,
    pub checks: Vec<Check>,
}

impl AuditReport {
    pub fn failing(&self) -> impl Iterator<Item = &Check> {
        self.checks
            .iter()
            .filter(|c| matches!(c.status, Status::Fail | Status::Warn))
    }
}

/// Context the agent knows and the audit cannot read from the system.
#[derive(Debug, Clone, Default)]
pub struct Inputs {
    /// Failed SSH logins seen in the current reporting period.
    pub ssh_failures: u64,
    pub protect_mode: bool,
    pub alerts_configured: bool,
}

pub fn grade(score: u8) -> &'static str {
    match score {
        90..=100 => "A",
        75..=89 => "B",
        60..=74 => "C",
        40..=59 => "D",
        _ => "F",
    }
}

/// The share of points kept, out of everything checked (at least 100 points,
/// so a handful of checks does not swing the score). A failed critical check
/// caps the score below a passing grade: one open backdoor outweighs any
/// number of good settings.
pub fn score(checks: &[Check]) -> u8 {
    let mut total: u32 = 0;
    let mut lost: u32 = 0;
    let mut critical_failure = false;
    for c in checks {
        if c.status == Status::Info {
            continue;
        }
        total += c.weight.points();
        lost += match c.status {
            Status::Fail => c.weight.points(),
            Status::Warn => c.weight.points() / 2,
            Status::Pass | Status::Info => 0,
        };
        critical_failure |= c.status == Status::Fail && c.weight == Weight::Critical;
    }
    let total = total.max(100);
    let kept = (total.saturating_sub(lost) * 100 + total / 2) / total;
    let kept = if critical_failure { kept.min(59) } else { kept };
    kept.min(100) as u8
}

/// Builds checks with texts in the requested language.
struct Builder {
    ru: bool,
    checks: Vec<Check>,
}

impl Builder {
    fn tr(&self, en: &str, ru: &str) -> String {
        (if self.ru { ru } else { en }).to_owned()
    }

    #[allow(clippy::too_many_arguments)]
    fn push(
        &mut self,
        id: &str,
        status: Status,
        weight: Weight,
        title: (&str, &str),
        detail: String,
        recommendation: (&str, &str),
    ) {
        let recommendation = if status == Status::Pass {
            String::new()
        } else {
            self.tr(recommendation.0, recommendation.1)
        };
        let title = self.tr(title.0, title.1);
        self.checks.push(Check {
            id: id.to_owned(),
            status,
            weight,
            title,
            detail,
            recommendation,
        });
    }
}

/// Runs every check. Blocking: takes about a second, mostly hashing binaries.
pub fn run(language: Language, inputs: &Inputs) -> AuditReport {
    let mut b = Builder {
        ru: language == Language::Ru,
        checks: Vec::new(),
    };
    let firewall = firewall_active();

    ssh_checks(&mut b, inputs);
    firewall_check(&mut b, firewall);
    exposed_services_check(&mut b, firewall);
    update_checks(&mut b);
    account_checks(&mut b);
    integrity_checks(&mut b);
    kernel_checks(&mut b);
    file_checks(&mut b);
    docker_checks(&mut b);
    system_checks(&mut b);
    agent_checks(&mut b, inputs);

    // Checks from the feed and /etc/stolasedr/audit.d.
    let (rules, errors) = crate::audit_rules::load();
    let built_in: std::collections::HashSet<String> =
        b.checks.iter().map(|c| c.id.clone()).collect();
    b.checks
        .extend(crate::audit_rules::evaluate(&rules, language, &built_in));
    for error in errors {
        b.push(
            "audit_rules_invalid",
            Status::Info,
            Weight::Low,
            ("Invalid audit rule file", "Ошибка в файле проверок"),
            error,
            ("Fix or remove the file.", "Исправьте или удалите файл."),
        );
    }

    let score = score(&b.checks);
    AuditReport {
        score,
        grade: grade(score).to_owned(),
        generated_at: Utc::now(),
        checks: b.checks,
    }
}

// --- SSH ----------------------------------------------------------------------

/// Effective sshd settings, lower-cased keys. `sshd -T` gives the exact
/// configuration including defaults; parsing the files is the fallback.
fn sshd_settings() -> Option<BTreeMap<String, String>> {
    let from_sshd = Command::new("sshd")
        .arg("-T")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
    if let Some(text) = from_sshd {
        return Some(parse_sshd(&text));
    }
    let main = fs::read_to_string("/etc/ssh/sshd_config").ok()?;
    let mut text = String::new();
    // Ubuntu includes sshd_config.d/*.conf at the top; the first value of a
    // keyword wins, so the include files go first.
    if let Ok(entries) = fs::read_dir("/etc/ssh/sshd_config.d") {
        let mut files: Vec<_> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "conf"))
            .collect();
        files.sort();
        for file in files {
            if let Ok(content) = fs::read_to_string(file) {
                text.push_str(&content);
                text.push('\n');
            }
        }
    }
    text.push_str(&main);
    Some(parse_sshd(&text))
}

fn parse_sshd(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Settings inside a Match block apply only to some users.
        if line.to_ascii_lowercase().starts_with("match ") {
            break;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        if let (Some(key), Some(value)) = (parts.next(), parts.next()) {
            map.entry(key.to_ascii_lowercase())
                .or_insert_with(|| value.trim().to_ascii_lowercase());
        }
    }
    map
}

fn ssh_checks(b: &mut Builder, inputs: &Inputs) {
    let Some(ssh) = sshd_settings() else {
        b.push(
            "ssh_server",
            Status::Info,
            Weight::Low,
            ("SSH server", "SSH-сервер"),
            b.tr(
                "OpenSSH server configuration not found",
                "Конфигурация OpenSSH не найдена",
            ),
            ("", ""),
        );
        return;
    };
    let get = |k: &str, default: &str| ssh.get(k).cloned().unwrap_or_else(|| default.to_owned());

    let root = get("permitrootlogin", "prohibit-password");
    let status = if root == "yes" {
        Status::Fail
    } else {
        Status::Pass
    };
    b.push(
        "ssh_root_login",
        status,
        Weight::High,
        ("Root login over SSH", "Вход root по SSH"),
        format!("PermitRootLogin {root}"),
        (
            "Set `PermitRootLogin prohibit-password` (keys only) or `no` in /etc/ssh/sshd_config and restart ssh.",
            "Укажите `PermitRootLogin prohibit-password` (только ключи) или `no` в /etc/ssh/sshd_config и перезапустите ssh.",
        ),
    );

    let password = get("passwordauthentication", "yes");
    let status = match (password.as_str(), inputs.ssh_failures) {
        ("yes", n) if n >= 100 => Status::Fail,
        ("yes", _) => Status::Warn,
        _ => Status::Pass,
    };
    let detail = if inputs.ssh_failures > 0 {
        format!(
            "PasswordAuthentication {password}; {} {}",
            inputs.ssh_failures,
            b.tr(
                "failed logins in the current period",
                "неудачных входов за текущий период"
            )
        )
    } else {
        format!("PasswordAuthentication {password}")
    };
    b.push(
        "ssh_password_auth",
        status,
        Weight::High,
        ("SSH password authentication", "Вход по паролю в SSH"),
        detail,
        (
            "Use SSH keys and set `PasswordAuthentication no`; bots try passwords on every public server.",
            "Используйте SSH-ключи и укажите `PasswordAuthentication no`: боты перебирают пароли на любом публичном сервере.",
        ),
    );

    let empty = get("permitemptypasswords", "no");
    b.push(
        "ssh_empty_passwords",
        if empty == "yes" {
            Status::Fail
        } else {
            Status::Pass
        },
        Weight::Critical,
        ("SSH empty passwords", "Пустые пароли в SSH"),
        format!("PermitEmptyPasswords {empty}"),
        (
            "Set `PermitEmptyPasswords no`.",
            "Укажите `PermitEmptyPasswords no`.",
        ),
    );

    let tries: u32 = get("maxauthtries", "6").parse().unwrap_or(6);
    b.push(
        "ssh_max_auth_tries",
        if tries > 6 {
            Status::Warn
        } else {
            Status::Pass
        },
        Weight::Low,
        (
            "SSH attempts per connection",
            "Попыток входа за одно подключение",
        ),
        format!("MaxAuthTries {tries}"),
        (
            "Set `MaxAuthTries 3` to slow down guessing.",
            "Укажите `MaxAuthTries 3`, чтобы замедлить перебор.",
        ),
    );

    let x11 = get("x11forwarding", "no");
    b.push(
        "ssh_x11_forwarding",
        if x11 == "yes" {
            Status::Warn
        } else {
            Status::Pass
        },
        Weight::Low,
        ("SSH X11 forwarding", "Проброс X11 в SSH"),
        format!("X11Forwarding {x11}"),
        (
            "Servers rarely need it: set `X11Forwarding no`.",
            "Серверу это почти никогда не нужно: укажите `X11Forwarding no`.",
        ),
    );
}

// --- Firewall and exposed services ------------------------------------------

fn run_output(program: &str, args: &[&str]) -> Option<String> {
    Command::new(program)
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
}

/// True when some firewall drops unsolicited inbound traffic.
fn firewall_active() -> bool {
    if run_output("ufw", &["status"]).is_some_and(|s| s.contains("Status: active")) {
        return true;
    }
    if let Some(rules) = run_output("nft", &["list", "ruleset"]) {
        // Any input chain whose default policy drops traffic. StolasEDR's
        // own table uses `policy accept`, so it does not count.
        let drops = rules
            .lines()
            .any(|l| l.contains("hook input") && l.contains("policy drop"));
        if drops {
            return true;
        }
    }
    for tool in ["iptables", "ip6tables"] {
        if run_output(tool, &["-S", "INPUT"])
            .is_some_and(|s| s.lines().any(|l| l.trim() == "-P INPUT DROP"))
        {
            return true;
        }
    }
    false
}

fn firewall_check(b: &mut Builder, active: bool) {
    let detail = if active {
        b.tr("Inbound traffic is filtered", "Входящий трафик фильтруется")
    } else {
        b.tr(
            "No firewall drops unsolicited inbound traffic",
            "Нет фильтрации входящего трафика",
        )
    };
    b.push(
        "firewall",
        if active { Status::Pass } else { Status::Fail },
        Weight::High,
        ("Firewall", "Файрвол"),
        detail,
        (
            "Enable a firewall that allows only the ports you need, e.g. `ufw allow OpenSSH && ufw allow 80,443/tcp && ufw enable`.",
            "Включите файрвол и откройте только нужные порты, например `ufw allow OpenSSH && ufw allow 80,443/tcp && ufw enable`.",
        ),
    );
}

/// Services that must never be reachable from the internet.
const DANGEROUS_PORTS: &[(u16, &str, Weight)] = &[
    (2375, "Docker API", Weight::Critical),
    (6379, "Redis", Weight::Critical),
    (27017, "MongoDB", Weight::Critical),
    (9200, "Elasticsearch", Weight::Critical),
    (11211, "Memcached", Weight::Critical),
    (5984, "CouchDB", Weight::High),
    (3306, "MySQL/MariaDB", Weight::High),
    (5432, "PostgreSQL", Weight::High),
    (9042, "Cassandra", Weight::High),
    (8086, "InfluxDB", Weight::High),
    (15672, "RabbitMQ management", Weight::High),
    (5672, "RabbitMQ", Weight::Medium),
];

fn is_any_address(ip: Option<IpAddr>) -> bool {
    ip.is_some_and(|ip| ip.is_unspecified())
}

fn exposed_services_check(b: &mut Builder, firewall: bool) {
    let mut exposed: Vec<(&str, u16, Weight)> = Vec::new();
    for socket in procscan::read_tcp_sockets() {
        if socket.state != procscan::TCP_LISTEN || !is_any_address(socket.local_ip) {
            continue;
        }
        if let Some((port, name, weight)) = DANGEROUS_PORTS
            .iter()
            .find(|(p, _, _)| *p == socket.local_port)
        {
            if !exposed.iter().any(|(_, p, _)| p == port) {
                exposed.push((name, *port, *weight));
            }
        }
    }
    if exposed.is_empty() {
        b.push(
            "exposed_services",
            Status::Pass,
            Weight::High,
            (
                "Databases open to the internet",
                "Базы данных, открытые в интернет",
            ),
            b.tr(
                "No database or admin service listens on all interfaces",
                "Базы данных и служебные сервисы не слушают все интерфейсы",
            ),
            ("", ""),
        );
        return;
    }
    let weight = exposed
        .iter()
        .map(|(_, _, w)| *w)
        .max()
        .unwrap_or(Weight::High);
    let list = exposed
        .iter()
        .map(|(name, port, _)| format!("{name} :{port}"))
        .collect::<Vec<_>>()
        .join(", ");
    let detail = if firewall {
        format!(
            "{list} ({})",
            b.tr(
                "may be filtered by the firewall",
                "возможно, закрыто файрволом"
            )
        )
    } else {
        list
    };
    b.push(
        "exposed_services",
        if firewall { Status::Warn } else { Status::Fail },
        weight,
        ("Databases open to the internet", "Базы данных, открытые в интернет"),
        detail,
        (
            "Bind these services to 127.0.0.1 (bind-address / bind) or block their ports in the firewall. Exposed Redis, MongoDB and Docker API are taken over within hours.",
            "Привяжите эти сервисы к 127.0.0.1 (bind-address / bind) или закройте порты файрволом. Открытые Redis, MongoDB и Docker API захватывают за считанные часы.",
        ),
    );
}

// --- Updates ------------------------------------------------------------------

fn update_checks(b: &mut Builder) {
    // apt-check prints "<updates>;<security updates>" on stderr.
    let pending = Command::new("/usr/lib/update-notifier/apt-check")
        .output()
        .ok()
        .and_then(|o| {
            let text = String::from_utf8_lossy(&o.stderr).into_owned();
            let (all, security) = text.trim().split_once(';')?;
            Some((all.parse::<u32>().ok()?, security.parse::<u32>().ok()?))
        });
    match pending {
        Some((all, security)) => {
            let status = match security {
                0 => Status::Pass,
                1..=9 => Status::Warn,
                _ => Status::Fail,
            };
            let detail = if b.ru {
                format!("Доступно обновлений: {all}, из них безопасности: {security}")
            } else {
                format!("{all} updates available, {security} of them security updates")
            };
            b.push(
                "security_updates",
                status,
                Weight::High,
                ("Security updates", "Обновления безопасности"),
                detail,
                (
                    "Install them: `apt update && apt upgrade`.",
                    "Установите: `apt update && apt upgrade`.",
                ),
            );
        }
        None if has_dnf() => dnf_update_check(b),
        None => b.push(
            "security_updates",
            Status::Info,
            Weight::High,
            ("Security updates", "Обновления безопасности"),
            b.tr(
                "Could not determine pending updates",
                "Не удалось определить ожидающие обновления",
            ),
            (
                "Check with `apt list --upgradable`.",
                "Проверьте: `apt list --upgradable`.",
            ),
        ),
    }

    // Debian/Ubuntu flag file; on the RHEL family `needs-restarting -r`
    // (dnf-utils) exits with 1 when a reboot is needed.
    let reboot = Path::new("/var/run/reboot-required").exists()
        || Command::new("needs-restarting")
            .arg("-r")
            .output()
            .is_ok_and(|o| o.status.code() == Some(1));
    b.push(
        "reboot_required",
        if reboot { Status::Warn } else { Status::Pass },
        Weight::Medium,
        ("Pending reboot", "Ожидает перезагрузки"),
        if reboot {
            b.tr(
                "Updates (often the kernel) need a reboot to take effect",
                "Обновления (часто ядро) применятся только после перезагрузки",
            )
        } else {
            b.tr("No reboot pending", "Перезагрузка не требуется")
        },
        (
            "Reboot at a convenient time.",
            "Перезагрузите сервер в удобное время.",
        ),
    );

    if has_dnf() && !Path::new("/etc/apt").exists() {
        dnf_automatic_check(b);
        return;
    }
    let auto = fs::read_to_string("/etc/apt/apt.conf.d/20auto-upgrades")
        .map(|s| s.contains("Unattended-Upgrade \"1\""))
        .unwrap_or(false);
    b.push(
        "auto_updates",
        if auto { Status::Pass } else { Status::Warn },
        Weight::Medium,
        ("Automatic security updates", "Автоматические обновления безопасности"),
        if auto {
            b.tr("unattended-upgrades is enabled", "unattended-upgrades включён")
        } else {
            b.tr("unattended-upgrades is not enabled", "unattended-upgrades не включён")
        },
        (
            "Enable it: `apt install unattended-upgrades && dpkg-reconfigure -plow unattended-upgrades`.",
            "Включите: `apt install unattended-upgrades && dpkg-reconfigure -plow unattended-upgrades`.",
        ),
    );
}

fn has_dnf() -> bool {
    ["/usr/bin/dnf", "/usr/bin/yum"]
        .iter()
        .any(|p| Path::new(p).exists())
}

fn dnf() -> &'static str {
    if Path::new("/usr/bin/dnf").exists() {
        "dnf"
    } else {
        "yum"
    }
}

/// RHEL family: security advisories from the local metadata cache only
/// (`-C`), so the audit never waits on the network.
fn dnf_update_check(b: &mut Builder) {
    let tool = dnf();
    let security = run_output(tool, &["-q", "-C", "updateinfo", "list", "--security"]).map(|out| {
        out.lines()
            .filter(|l| !l.trim().is_empty() && !l.starts_with("Last metadata"))
            .count()
    });
    let (status, detail) = match security {
        Some(0) => (
            Status::Pass,
            b.tr(
                "No pending security updates",
                "Ожидающих обновлений безопасности нет",
            )
            .to_owned(),
        ),
        Some(n) => (
            if n < 10 { Status::Warn } else { Status::Fail },
            if b.ru {
                format!("Ожидающих обновлений безопасности: {n}")
            } else {
                format!("{n} security updates pending")
            },
        ),
        None => (
            Status::Info,
            b.tr(
                "Could not determine pending updates",
                "Не удалось определить ожидающие обновления",
            )
            .to_owned(),
        ),
    };
    b.push(
        "security_updates",
        status,
        Weight::High,
        ("Security updates", "Обновления безопасности"),
        detail,
        (
            "Install them: `dnf upgrade --security`.",
            "Установите: `dnf upgrade --security`.",
        ),
    );
}

fn dnf_automatic_check(b: &mut Builder) {
    let enabled = [
        "dnf-automatic-install.timer",
        "dnf-automatic.timer",
        "dnf5-automatic.timer",
    ]
    .iter()
    .any(|unit| {
        Command::new("systemctl")
            .args(["is-enabled", "--quiet", unit])
            .status()
            .is_ok_and(|s| s.success())
    });
    b.push(
        "auto_updates",
        if enabled { Status::Pass } else { Status::Warn },
        Weight::Medium,
        ("Automatic security updates", "Автоматические обновления безопасности"),
        if enabled {
            b.tr("dnf-automatic is enabled", "dnf-automatic включён")
        } else {
            b.tr("dnf-automatic is not enabled", "dnf-automatic не включён")
        },
        (
            "Enable it: `dnf install dnf-automatic`, set `upgrade_type = security` and `apply_updates = yes` in /etc/dnf/automatic.conf, then `systemctl enable --now dnf-automatic.timer`.",
            "Включите: `dnf install dnf-automatic`, в /etc/dnf/automatic.conf задайте `upgrade_type = security` и `apply_updates = yes`, затем `systemctl enable --now dnf-automatic.timer`.",
        ),
    );
}

// --- Accounts -----------------------------------------------------------------

fn account_checks(b: &mut Builder) {
    let accounts = users::read_passwd();
    let extra_root: Vec<String> = accounts
        .iter()
        .filter(|a| a.uid == 0 && a.name != "root")
        .map(|a| a.name.clone())
        .collect();
    b.push(
        "extra_root_accounts",
        if extra_root.is_empty() { Status::Pass } else { Status::Fail },
        Weight::Critical,
        ("Extra accounts with root rights", "Лишние аккаунты с правами root"),
        if extra_root.is_empty() {
            b.tr("Only root has UID 0", "UID 0 есть только у root")
        } else {
            extra_root.join(", ")
        },
        (
            "An extra UID 0 account is a classic backdoor: investigate, then `stolasedr users lock <name>`.",
            "Лишний аккаунт с UID 0 — классический бэкдор: разберитесь и выполните `stolasedr users lock <имя>`.",
        ),
    );

    let shadow = fs::read_to_string("/etc/shadow").unwrap_or_default();
    let login_capable: Vec<&str> = accounts
        .iter()
        .filter(|a| a.has_login_shell())
        .map(|a| a.name.as_str())
        .collect();
    let empty: Vec<String> = shadow
        .lines()
        .filter_map(|l| {
            let mut parts = l.split(':');
            let name = parts.next()?;
            let password = parts.next()?;
            (password.is_empty() && login_capable.contains(&name)).then(|| name.to_owned())
        })
        .collect();
    if !shadow.is_empty() {
        b.push(
            "empty_passwords",
            if empty.is_empty() {
                Status::Pass
            } else {
                Status::Fail
            },
            Weight::Critical,
            ("Accounts without a password", "Аккаунты без пароля"),
            if empty.is_empty() {
                b.tr(
                    "Every login account has a password or is locked",
                    "У всех аккаунтов со входом есть пароль или они заблокированы",
                )
            } else {
                empty.join(", ")
            },
            (
                "Set a password or lock them: `passwd -l <name>`.",
                "Задайте пароль или заблокируйте: `passwd -l <имя>`.",
            ),
        );
    }

    let nopasswd = sudo_nopasswd_all();
    b.push(
        "sudo_nopasswd",
        if nopasswd.is_empty() { Status::Pass } else { Status::Warn },
        Weight::Low,
        ("sudo without password", "sudo без пароля"),
        if nopasswd.is_empty() {
            b.tr("No NOPASSWD: ALL rules", "Правил NOPASSWD: ALL нет")
        } else {
            nopasswd.join(", ")
        },
        (
            "Anyone who gets this account becomes root without a password. Keep NOPASSWD only where automation needs it.",
            "Кто получит этот аккаунт, станет root без пароля. Оставляйте NOPASSWD только там, где это нужно автоматике.",
        ),
    );
}

fn sudo_nopasswd_all() -> Vec<String> {
    let mut files = vec![Path::new("/etc/sudoers").to_path_buf()];
    if let Ok(entries) = fs::read_dir("/etc/sudoers.d") {
        files.extend(entries.filter_map(Result::ok).map(|e| e.path()));
    }
    let mut found = Vec::new();
    for file in files {
        let Ok(content) = fs::read_to_string(&file) else {
            continue;
        };
        for line in content.lines().map(str::trim) {
            if line.starts_with('#') || line.starts_with("Defaults") {
                continue;
            }
            let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
            if compact.to_ascii_uppercase().contains("NOPASSWD:ALL") {
                if let Some(who) = line.split_whitespace().next() {
                    if who != "root" && !found.iter().any(|f: &String| f == who) {
                        found.push(who.to_owned());
                    }
                }
            }
        }
    }
    found
}

// --- Integrity ------------------------------------------------------------------

/// Packages whose binaries rootkits like to replace.
const CRITICAL_PACKAGES: &[&str] = &[
    "coreutils",
    "procps",
    "openssh-server",
    "openssh-client",
    "util-linux",
    "login",
    "passwd",
    "sudo",
    "bash",
    "findutils",
    "iproute2",
    "net-tools",
    "psmisc",
    "cron",
    "systemd",
    "lsof",
];

fn md5sums_path(package: &str) -> Option<std::path::PathBuf> {
    let base = Path::new("/var/lib/dpkg/info");
    let plain = base.join(format!("{package}.md5sums"));
    if plain.exists() {
        return Some(plain);
    }
    let entries = fs::read_dir(base).ok()?;
    entries.filter_map(Result::ok).map(|e| e.path()).find(|p| {
        p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with(&format!("{package}:")) && n.ends_with(".md5sums"))
    })
}

fn md5_file(path: &Path) -> Option<String> {
    let mut file = crate::fsutil::open_regular(path).ok()?;
    let mut hasher = Md5::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
}

/// Binaries whose content differs from what the package shipped.
fn modified_binaries() -> (usize, Vec<String>) {
    let mut checked = 0;
    let mut modified = Vec::new();
    for package in CRITICAL_PACKAGES {
        let Some(list) = md5sums_path(package).and_then(|p| fs::read_to_string(p).ok()) else {
            continue;
        };
        for line in list.lines() {
            let Some((sum, rel)) = line.split_once("  ") else {
                continue;
            };
            let is_binary = ["usr/bin/", "usr/sbin/", "bin/", "sbin/"]
                .iter()
                .any(|p| rel.starts_with(p));
            if !is_binary {
                continue;
            }
            let path = Path::new("/").join(rel);
            // Diverted or alternative-managed files may legitimately be gone.
            let Some(actual) = md5_file(&path) else {
                continue;
            };
            checked += 1;
            if actual != sum.trim() {
                modified.push(format!("/{rel}"));
            }
        }
    }
    (checked, modified)
}

/// Package names on the RHEL family for the same programs.
const CRITICAL_RPMS: &[&str] = &[
    "coreutils",
    "procps-ng",
    "openssh-server",
    "openssh-clients",
    "util-linux",
    "shadow-utils",
    "sudo",
    "bash",
    "findutils",
    "iproute",
    "net-tools",
    "psmisc",
    "cronie",
    "systemd",
    "lsof",
];

fn is_binary_path(path: &str) -> bool {
    ["/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"]
        .iter()
        .any(|p| path.starts_with(p))
}

/// `rpm -V` reports a changed file digest with `5` in the third column:
/// `S.5....T.    /usr/bin/ls`. Configuration files (`c`) are skipped.
fn parse_rpm_verify(output: &str) -> Vec<String> {
    output
        .lines()
        .filter_map(|line| {
            let flags = line.get(..9)?;
            let rest = line.get(9..)?.trim_start();
            let path = match rest.split_once(char::is_whitespace) {
                Some((attr, path)) if attr.len() == 1 => path.trim(),
                _ => rest,
            };
            (flags.as_bytes()[2] == b'5' && is_binary_path(path)).then(|| path.to_owned())
        })
        .collect()
}

/// RHEL family: binaries of the critical packages and those whose digest
/// differs from the rpm database.
fn modified_binaries_rpm() -> (usize, Vec<String>) {
    let installed: Vec<&str> = CRITICAL_RPMS
        .iter()
        .copied()
        .filter(|p| run_output("rpm", &["-q", "--quiet", p]).is_some())
        .collect();
    if installed.is_empty() {
        return (0, Vec::new());
    }
    let checked = run_output("rpm", &[&["-ql"][..], &installed].concat())
        .map(|out| {
            out.lines()
                .filter(|l| is_binary_path(l) && Path::new(l).is_file())
                .count()
        })
        .unwrap_or(0);
    // rpm -V exits non-zero when anything differs; the output is what counts.
    let output = Command::new("rpm")
        .args(["-V", "--nodeps", "--noscripts"])
        .args(&installed)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    (checked, parse_rpm_verify(&output))
}

fn integrity_checks(b: &mut Builder) {
    let (checked, modified) = match modified_binaries() {
        (0, _) if Path::new("/usr/bin/rpm").exists() => modified_binaries_rpm(),
        result => result,
    };
    if checked == 0 {
        b.push(
            "binary_integrity",
            Status::Info,
            Weight::Critical,
            (
                "Integrity of system binaries",
                "Целостность системных программ",
            ),
            b.tr(
                "Package checksums are not available",
                "Контрольные суммы пакетов недоступны",
            ),
            ("", ""),
        );
    } else {
        let detail = if modified.is_empty() {
            if b.ru {
                format!("Проверено файлов: {checked}, изменённых нет")
            } else {
                format!("{checked} files checked, none modified")
            }
        } else {
            let mut shown: Vec<String> = modified.iter().take(5).cloned().collect();
            if modified.len() > 5 {
                shown.push(format!("… +{}", modified.len() - 5));
            }
            shown.join(", ")
        };
        b.push(
            "binary_integrity",
            if modified.is_empty() { Status::Pass } else { Status::Fail },
            Weight::Critical,
            ("Integrity of system binaries", "Целостность системных программ"),
            detail,
            (
                "System programs differ from the packaged versions, a typical sign of a rootkit. Verify with `debsums -c` (Debian, Ubuntu) or `rpm -Va` (RHEL family), reinstall the packages and investigate how they were changed.",
                "Системные программы отличаются от версий из пакетов — типичный признак руткита. Проверьте `debsums -c` (Debian, Ubuntu) или `rpm -Va` (семейство RHEL), переустановите пакеты и выясните, как их изменили.",
            ),
        );
    }

    let preload = fs::read_to_string("/etc/ld.so.preload")
        .map(|s| {
            s.lines()
                .any(|l| !l.trim().is_empty() && !l.trim().starts_with('#'))
        })
        .unwrap_or(false);
    b.push(
        "ld_preload",
        if preload { Status::Fail } else { Status::Pass },
        Weight::Critical,
        ("Libraries forced into every process", "Библиотеки, внедряемые во все процессы"),
        if preload {
            b.tr("/etc/ld.so.preload is not empty", "/etc/ld.so.preload не пуст")
        } else {
            b.tr("/etc/ld.so.preload is empty or absent", "/etc/ld.so.preload пуст или отсутствует")
        },
        (
            "Userland rootkits hide through /etc/ld.so.preload. Check the listed libraries and remove unknown ones.",
            "Руткиты прячутся через /etc/ld.so.preload. Проверьте указанные библиотеки и удалите незнакомые.",
        ),
    );
}

// --- Kernel hardening ---------------------------------------------------------

fn sysctl(path: &str) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_owned())
}

fn kernel_checks(b: &mut Builder) {
    let aslr = sysctl("/proc/sys/kernel/randomize_va_space");
    b.push(
        "aslr",
        if aslr.as_deref() == Some("2") {
            Status::Pass
        } else {
            Status::Warn
        },
        Weight::Medium,
        (
            "Address space randomisation (ASLR)",
            "Рандомизация адресов памяти (ASLR)",
        ),
        format!(
            "kernel.randomize_va_space = {}",
            aslr.unwrap_or_else(|| "?".into())
        ),
        (
            "Set `kernel.randomize_va_space = 2` in /etc/sysctl.conf.",
            "Укажите `kernel.randomize_va_space = 2` в /etc/sysctl.conf.",
        ),
    );

    let cookies = sysctl("/proc/sys/net/ipv4/tcp_syncookies");
    b.push(
        "syn_cookies",
        if cookies.as_deref() == Some("1") {
            Status::Pass
        } else {
            Status::Warn
        },
        Weight::Medium,
        (
            "SYN flood protection (SYN cookies)",
            "Защита от SYN-флуда (SYN cookies)",
        ),
        format!(
            "net.ipv4.tcp_syncookies = {}",
            cookies.unwrap_or_else(|| "?".into())
        ),
        (
            "Set `net.ipv4.tcp_syncookies = 1` in /etc/sysctl.conf.",
            "Укажите `net.ipv4.tcp_syncookies = 1` в /etc/sysctl.conf.",
        ),
    );

    let tmp_noexec = fs::read_to_string("/proc/mounts")
        .map(|m| {
            m.lines().any(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                f.get(1) == Some(&"/tmp")
                    && f.get(3)
                        .is_some_and(|o| o.split(',').any(|x| x == "noexec"))
            })
        })
        .unwrap_or(false);
    b.push(
        "tmp_noexec",
        if tmp_noexec { Status::Pass } else { Status::Warn },
        Weight::Low,
        ("Programs cannot run from /tmp", "Запуск программ из /tmp запрещён"),
        if tmp_noexec {
            b.tr("/tmp is mounted noexec", "/tmp смонтирован с noexec")
        } else {
            b.tr("/tmp allows executing files", "из /tmp можно запускать файлы")
        },
        (
            "Malware is usually dropped and started from /tmp. Mounting it with noexec blocks that (test your applications first).",
            "Вредоносы обычно скачиваются и запускаются из /tmp. Монтирование с noexec это блокирует (сначала проверьте свои приложения).",
        ),
    );
}

// --- Files and permissions ------------------------------------------------------

/// Where setuid programs have no business being.
const SUID_UNUSUAL_DIRS: &[&str] = &["/tmp", "/var/tmp", "/dev/shm", "/home", "/var/www", "/srv"];
const MAX_WALK: usize = 50_000;

fn mode_of(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    fs::symlink_metadata(path)
        .ok()
        .map(|m| m.permissions().mode() & 0o7777)
}

/// Setuid/setgid files under `dirs`, without following symlinks or leaving
/// the file system.
fn suid_files(dirs: &[&str]) -> Vec<String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let mut found = Vec::new();
    let mut seen = 0;
    for dir in dirs {
        let Ok(root) = fs::symlink_metadata(dir) else {
            continue;
        };
        let mut stack = vec![(Path::new(dir).to_path_buf(), 0usize)];
        while let Some((path, depth)) = stack.pop() {
            let Ok(entries) = fs::read_dir(&path) else {
                continue;
            };
            for entry in entries.filter_map(Result::ok) {
                seen += 1;
                if seen > MAX_WALK {
                    return found;
                }
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                if meta.dev() != root.dev() {
                    continue;
                }
                if meta.is_dir() && depth < 8 {
                    stack.push((entry.path(), depth + 1));
                } else if meta.is_file() && meta.permissions().mode() & 0o6000 != 0 {
                    found.push(entry.path().display().to_string());
                }
            }
        }
    }
    found
}

/// World-writable regular files under /etc (symlinks excluded).
fn world_writable_etc() -> Vec<String> {
    use std::os::unix::fs::PermissionsExt;
    let mut found = Vec::new();
    let mut stack = vec![(Path::new("/etc").to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.filter_map(Result::ok) {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_dir() && depth < 4 {
                stack.push((entry.path(), depth + 1));
            } else if meta.is_file() && meta.permissions().mode() & 0o002 != 0 {
                found.push(entry.path().display().to_string());
            }
        }
    }
    found
}

fn short_list(items: &[String]) -> String {
    let mut shown: Vec<String> = items.iter().take(5).cloned().collect();
    if items.len() > 5 {
        shown.push(format!("… +{}", items.len() - 5));
    }
    shown.join(", ")
}

fn file_checks(b: &mut Builder) {
    let suid = suid_files(SUID_UNUSUAL_DIRS);
    b.push(
        "suid_unusual",
        if suid.is_empty() { Status::Pass } else { Status::Fail },
        Weight::Critical,
        ("Setuid programs in user directories", "Setuid-программы в пользовательских каталогах"),
        if suid.is_empty() {
            b.tr("None in temporary, home or web directories", "В временных, домашних и веб-каталогах нет")
        } else {
            short_list(&suid)
        },
        (
            "A setuid binary in /tmp, a home or a web directory is a typical root backdoor. Check who created it and remove it.",
            "Setuid-программа в /tmp, домашнем или веб-каталоге — типичный бэкдор для получения root. Выясните, кто её создал, и удалите.",
        ),
    );

    let writable = world_writable_etc();
    b.push(
        "etc_world_writable",
        if writable.is_empty() {
            Status::Pass
        } else {
            Status::Fail
        },
        Weight::High,
        (
            "World-writable files in /etc",
            "Файлы в /etc, доступные на запись всем",
        ),
        if writable.is_empty() {
            b.tr("None", "Нет")
        } else {
            short_list(&writable)
        },
        (
            "Any user can change these settings. Run `chmod o-w` on them.",
            "Любой пользователь может менять эти настройки. Выполните для них `chmod o-w`.",
        ),
    );

    let mut bad: Vec<String> = Vec::new();
    for (path, max) in [
        ("/etc/shadow", 0o640),
        ("/etc/gshadow", 0o640),
        ("/etc/passwd", 0o644),
        ("/etc/group", 0o644),
        ("/etc/sudoers", 0o440),
        ("/etc/ssh/sshd_config", 0o644),
        ("/etc/crontab", 0o644),
    ] {
        if let Some(mode) = mode_of(Path::new(path)) {
            if mode & !max != 0 {
                bad.push(format!("{path} {mode:04o}"));
            }
        }
    }
    if let Ok(entries) = fs::read_dir("/etc/ssh") {
        for entry in entries.filter_map(Result::ok) {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("ssh_host_") && name.ends_with("_key") {
                if let Some(mode) = mode_of(&entry.path()) {
                    if mode & 0o077 != 0 {
                        bad.push(format!("{} {mode:04o}", entry.path().display()));
                    }
                }
            }
        }
    }
    b.push(
        "sensitive_file_permissions",
        if bad.is_empty() { Status::Pass } else { Status::Fail },
        Weight::High,
        ("Permissions of system files", "Права на системные файлы"),
        if bad.is_empty() {
            b.tr(
                "Password files, sudoers, SSH keys and crontab are protected",
                "Файлы паролей, sudoers, ключи SSH и crontab защищены",
            )
        } else {
            short_list(&bad)
        },
        (
            "Restore the defaults: `chmod 640 /etc/shadow /etc/gshadow; chmod 600 /etc/ssh/ssh_host_*_key; chmod 440 /etc/sudoers; chmod 644 /etc/passwd /etc/group /etc/crontab`.",
            "Верните стандартные права: `chmod 640 /etc/shadow /etc/gshadow; chmod 600 /etc/ssh/ssh_host_*_key; chmod 440 /etc/sudoers; chmod 644 /etc/passwd /etc/group /etc/crontab`.",
        ),
    );

    // authorized_keys that someone else can rewrite.
    let mut homes: Vec<std::path::PathBuf> = users::read_passwd()
        .into_iter()
        .filter(|a| a.has_login_shell())
        .map(|a| std::path::PathBuf::from(a.home))
        .collect();
    homes.sort();
    homes.dedup();
    let mut loose = Vec::new();
    for home in homes {
        for path in [home.join(".ssh"), home.join(".ssh/authorized_keys")] {
            if let Some(mode) = mode_of(&path) {
                if mode & 0o022 != 0 {
                    loose.push(format!("{} {mode:04o}", path.display()));
                }
            }
        }
    }
    b.push(
        "ssh_keys_permissions",
        if loose.is_empty() { Status::Pass } else { Status::Fail },
        Weight::High,
        ("Permissions of SSH keys", "Права на SSH-ключи"),
        if loose.is_empty() {
            b.tr(
                "Only owners can change authorized_keys",
                "authorized_keys могут менять только владельцы",
            )
        } else {
            short_list(&loose)
        },
        (
            "Others can add their key and log in: `chmod 700 ~/.ssh; chmod 600 ~/.ssh/authorized_keys`.",
            "Другие могут добавить свой ключ и войти: `chmod 700 ~/.ssh; chmod 600 ~/.ssh/authorized_keys`.",
        ),
    );
}

// --- Docker ---------------------------------------------------------------------

fn docker_checks(b: &mut Builder) {
    let socket = Path::new("/var/run/docker.sock");
    let Some(mode) = mode_of(socket) else {
        return;
    };
    b.push(
        "docker_socket",
        if mode & 0o002 != 0 {
            Status::Fail
        } else {
            Status::Pass
        },
        Weight::Critical,
        ("Docker socket permissions", "Права на сокет Docker"),
        format!("{} {mode:04o}", socket.display()),
        (
            "Access to the Docker socket equals root. Restore `chmod 660 /var/run/docker.sock`.",
            "Доступ к сокету Docker равен правам root. Верните `chmod 660 /var/run/docker.sock`.",
        ),
    );

    let members: Vec<String> = fs::read_to_string("/etc/group")
        .unwrap_or_default()
        .lines()
        .find_map(|l| {
            let mut parts = l.split(':');
            (parts.next()? == "docker").then(|| parts.nth(2).unwrap_or("").to_owned())
        })
        .map(|list| {
            list.split(',')
                .filter(|m| !m.is_empty() && *m != "root")
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    b.push(
        "docker_group",
        if members.is_empty() { Status::Pass } else { Status::Warn },
        Weight::Medium,
        ("Members of the docker group", "Участники группы docker"),
        if members.is_empty() {
            b.tr("No users besides root", "Кроме root никого")
        } else {
            members.join(", ")
        },
        (
            "Members of the docker group can become root through any container. Keep only administrators there.",
            "Участники группы docker могут получить root через любой контейнер. Оставьте там только администраторов.",
        ),
    );
}

// --- System services ------------------------------------------------------------

fn service_active(units: &[&str]) -> Option<String> {
    units.iter().find_map(|unit| {
        Command::new("systemctl")
            .args(["is-active", "--quiet", unit])
            .status()
            .ok()
            .filter(|s| s.success())
            .map(|_| (*unit).to_owned())
    })
}

fn system_checks(b: &mut Builder) {
    let ntp = service_active(&[
        "systemd-timesyncd",
        "chrony",
        "chronyd",
        "ntp",
        "ntpd",
        "ntpsec",
    ]);
    b.push(
        "time_sync",
        if ntp.is_some() { Status::Pass } else { Status::Warn },
        Weight::Low,
        ("Time synchronisation", "Синхронизация времени"),
        ntp.unwrap_or_else(|| b.tr("No time sync service is active", "Служба синхронизации времени не запущена")),
        (
            "Wrong clocks break TLS and make logs useless for investigation: `timedatectl set-ntp true`.",
            "Неверное время ломает TLS и делает журналы бесполезными для расследования: `timedatectl set-ntp true`.",
        ),
    );

    let apparmor = sysctl("/sys/module/apparmor/parameters/enabled").as_deref() == Some("Y");
    let selinux = sysctl("/sys/fs/selinux/enforce").as_deref() == Some("1");
    b.push(
        "mandatory_access_control",
        if apparmor || selinux { Status::Pass } else { Status::Warn },
        Weight::Low,
        ("AppArmor / SELinux", "AppArmor / SELinux"),
        match (apparmor, selinux) {
            (true, _) => b.tr("AppArmor is enabled", "AppArmor включён"),
            (_, true) => b.tr("SELinux is enforcing", "SELinux в режиме enforcing"),
            _ => b.tr("Neither is active", "Ни один не активен"),
        },
        (
            "They confine services so that a hacked one cannot read the whole system. Keep the distribution default enabled.",
            "Они ограничивают службы, чтобы взломанная не могла читать всю систему. Оставьте включённым то, что идёт с дистрибутивом.",
        ),
    );

    let dumpable = sysctl("/proc/sys/fs/suid_dumpable");
    b.push(
        "suid_core_dumps",
        if dumpable.as_deref() == Some("0") {
            Status::Pass
        } else {
            Status::Warn
        },
        Weight::Low,
        (
            "Core dumps of privileged programs",
            "Дампы памяти привилегированных программ",
        ),
        format!(
            "fs.suid_dumpable = {}",
            dumpable.unwrap_or_else(|| "?".into())
        ),
        (
            "Memory of setuid programs may hold password hashes. Set `fs.suid_dumpable = 0`.",
            "Память setuid-программ может содержать хеши паролей. Укажите `fs.suid_dumpable = 0`.",
        ),
    );

    let persistent = Path::new("/var/log/journal").is_dir();
    b.push(
        "journal_persistent",
        if persistent { Status::Pass } else { Status::Warn },
        Weight::Low,
        ("System journal kept across reboots", "Системный журнал сохраняется после перезагрузки"),
        if persistent {
            b.tr("/var/log/journal exists", "/var/log/journal существует")
        } else {
            b.tr("The journal is lost on reboot", "Журнал теряется при перезагрузке")
        },
        (
            "Without history an intrusion cannot be investigated: `mkdir -p /var/log/journal && systemctl restart systemd-journald`.",
            "Без истории взлом не расследовать: `mkdir -p /var/log/journal && systemctl restart systemd-journald`.",
        ),
    );
}

// --- StolasEDR itself -------------------------------------------------------

fn agent_checks(b: &mut Builder, inputs: &Inputs) {
    b.push(
        "protect_mode",
        if inputs.protect_mode { Status::Pass } else { Status::Warn },
        Weight::Low,
        ("Automatic protection", "Автоматическая защита"),
        if inputs.protect_mode {
            b.tr("StolasEDR blocks attacks automatically", "StolasEDR блокирует атаки автоматически")
        } else {
            b.tr("StolasEDR only reports attacks", "StolasEDR только сообщает об атаках")
        },
        (
            "Set `mode = \"protect\"` in /etc/stolasedr/config.toml to ban attackers and stop miners automatically.",
            "Укажите `mode = \"protect\"` в /etc/stolasedr/config.toml, чтобы атакующие банились, а майнеры останавливались автоматически.",
        ),
    );
    b.push(
        "alerts_configured",
        if inputs.alerts_configured {
            Status::Pass
        } else {
            Status::Warn
        },
        Weight::Low,
        ("Alert delivery", "Доставка уведомлений"),
        if inputs.alerts_configured {
            b.tr(
                "Alerts are delivered to Telegram",
                "Уведомления приходят в Telegram",
            )
        } else {
            b.tr(
                "Alerts only go to the system journal",
                "Уведомления пишутся только в системный журнал",
            )
        },
        (
            "Run `stolasedr telegram set`.",
            "Выполните `stolasedr telegram set`.",
        ),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpm_verify_reports_changed_binaries_only() {
        let output = "S.5....T.    /usr/bin/ls\n\
                      .......T.  c /etc/ssh/sshd_config\n\
                      S.5....T.  c /etc/sudoers\n\
                      ..5......    /usr/share/doc/x\n\
                      missing     /usr/sbin/ss\n\
                      ..5......    /usr/sbin/sshd\n";
        assert_eq!(
            parse_rpm_verify(output),
            vec!["/usr/bin/ls", "/usr/sbin/sshd"]
        );
    }

    fn check(status: Status, weight: Weight) -> Check {
        Check {
            id: "x".into(),
            status,
            weight,
            title: String::new(),
            detail: String::new(),
            recommendation: String::new(),
        }
    }

    #[test]
    fn scores_and_grades() {
        assert_eq!(score(&[check(Status::Pass, Weight::Critical)]), 100);
        assert_eq!(score(&[check(Status::Fail, Weight::High)]), 88);
        assert_eq!(score(&[check(Status::Warn, Weight::High)]), 94);
        let many: Vec<Check> = (0..10)
            .map(|_| check(Status::Fail, Weight::Critical))
            .collect();
        assert_eq!(score(&many), 0);
        // One failed critical check keeps the grade below C however good the rest is.
        let mut mostly_good: Vec<Check> =
            (0..30).map(|_| check(Status::Pass, Weight::High)).collect();
        mostly_good.push(check(Status::Fail, Weight::Critical));
        assert_eq!(score(&mostly_good), 59);
        // Many passing checks dilute a single warning.
        let mut diluted: Vec<Check> = (0..20).map(|_| check(Status::Pass, Weight::High)).collect();
        diluted.push(check(Status::Fail, Weight::Medium));
        assert_eq!(score(&diluted), 98);
        assert_eq!(grade(95), "A");
        assert_eq!(grade(80), "B");
        assert_eq!(grade(10), "F");
    }

    #[test]
    fn parses_sshd_config_first_value_wins_and_stops_at_match() {
        let text = "# comment\nPermitRootLogin no\nPermitRootLogin yes\nPasswordAuthentication yes\nMatch User git\n  PasswordAuthentication no\n";
        let map = parse_sshd(text);
        assert_eq!(map.get("permitrootlogin").map(String::as_str), Some("no"));
        assert_eq!(
            map.get("passwordauthentication").map(String::as_str),
            Some("yes")
        );
    }

    #[test]
    fn audit_runs_and_produces_consistent_report() {
        let report = run(Language::Ru, &Inputs::default());
        assert!(!report.checks.is_empty());
        assert_eq!(report.score, score(&report.checks));
        assert_eq!(report.grade, grade(report.score));
        assert!(report.checks.iter().all(|c| c.status == Status::Pass
            || !c.recommendation.is_empty()
            || c.status == Status::Info));
    }
}
