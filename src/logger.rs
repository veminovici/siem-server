use anyhow::Result;
use chrono::Utc;
use serde_json::json;
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::RwLock;

use crate::events::SiemEvent;
use crate::config::Config;

#[derive(Clone)]
pub struct SiemLogger {
    config: Arc<Config>,
    stats: Arc<LoggerStats>,
}

#[derive(Default)]
struct LoggerStats {
    events_logged: AtomicU64,
    errors_count: AtomicU64,
    last_log_time: RwLock<Option<chrono::DateTime<Utc>>>,
}

impl SiemLogger {
    pub fn new(config: &Config) -> Result<Self> {
        // Ensure log directory exists
        if let Some(log_dir) = config.logging.file_path.parent() {
            std::fs::create_dir_all(log_dir)?;
        }

        Ok(Self {
            config: Arc::new(config.clone()),
            stats: Arc::new(LoggerStats::default()),
        })
    }

    pub async fn log_event(&self, event: &SiemEvent) -> Result<()> {
        let log_entry = self.format_event_for_siem(event)?;
        
        // Log to different outputs based on configuration
        if self.config.logging.enable_stdout {
            self.log_to_stdout(&log_entry).await?;
        }

        if self.config.logging.enable_file {
            self.log_to_file(&log_entry).await?;
        }

        if self.config.logging.enable_syslog {
            self.log_to_syslog(&log_entry).await?;
        }

        // Update statistics
        self.stats.events_logged.fetch_add(1, Ordering::Relaxed);
        {
            let mut last_log = self.stats.last_log_time.write().await;
            *last_log = Some(Utc::now());
        }

        Ok(())
    }

    fn format_event_for_siem(&self, event: &SiemEvent) -> Result<String> {
        // Create a comprehensive SIEM-compatible log entry
        let mut siem_entry = json!({
            "@timestamp": event.timestamp.to_rfc3339(),
            "event": {
                "id": event.id,
                "type": event.event_type,
                "severity": event.severity,
                "created": event.timestamp.to_rfc3339(),
                "kind": "event",
                "category": self.get_event_category(&event.event_type),
                "action": self.get_event_action(&event.event_type),
            },
            "source": {
                "name": event.source,
                "type": "siem-server",
                "version": env!("CARGO_PKG_VERSION"),
            },
            "message": event.message,
            "tags": event.tags,
            "level": self.map_severity_to_level(&event.severity),
            "service": {
                "name": "siem-server",
                "version": env!("CARGO_PKG_VERSION"),
            },
            "host": {
                "name": self.get_hostname(),
                "ip": self.get_host_ip(),
            },
            "user": self.extract_user_info(event),
            "network": self.extract_network_info(event),
            "process": {
                "name": "siem-server",
                "pid": std::process::id(),
            },
            "log": {
                "level": self.map_severity_to_level(&event.severity),
                "logger": "siem-server",
            }
        });

        // Add custom fields from event details
        if let serde_json::Value::Object(ref mut obj) = siem_entry {
            for (key, value) in &event.details {
                obj.insert(format!("custom.{}", key), value.clone());
            }
        }

        // Add SIEM-specific fields
        if let serde_json::Value::Object(ref mut obj) = siem_entry {
            obj.insert("siem".to_string(), json!({
                "event_id": event.id,
                "event_type": event.event_type,
                "severity": event.severity,
                "source_system": event.source,
                "raw_message": event.message,
            }));
        }

        Ok(serde_json::to_string_pretty(&siem_entry)?)
    }

    async fn log_to_stdout(&self, log_entry: &str) -> Result<()> {
        println!("{}", log_entry);
        Ok(())
    }

    async fn log_to_file(&self, log_entry: &str) -> Result<()> {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.config.logging.file_path)?;

        writeln!(file, "{}", log_entry)?;
        file.flush()?;
        Ok(())
    }

    async fn log_to_syslog(&self, log_entry: &str) -> Result<()> {
        // For now, just log to stderr as syslog implementation is complex
        // In production, you would use a proper syslog library
        eprintln!("SYSLOG: {}", log_entry);
        Ok(())
    }

    fn extract_severity_from_log(&self, log_entry: &str) -> &str {
        if log_entry.contains("\"severity\": \"critical\"") {
            "critical"
        } else if log_entry.contains("\"severity\": \"error\"") {
            "error"
        } else if log_entry.contains("\"severity\": \"warning\"") {
            "warning"
        } else {
            "info"
        }
    }

    fn get_event_category(&self, event_type: &str) -> String {
        match event_type {
            "authentication" => "authentication".to_string(),
            "network" => "network".to_string(),
            "system" => "host".to_string(),
            "security" => "threat".to_string(),
            "application" => "web".to_string(),
            _ => "unknown".to_string(),
        }
    }

    fn get_event_action(&self, event_type: &str) -> String {
        match event_type {
            "authentication" => "user-login".to_string(),
            "network" => "network-connection".to_string(),
            "system" => "system-event".to_string(),
            "security" => "security-alert".to_string(),
            "application" => "api-call".to_string(),
            _ => "unknown".to_string(),
        }
    }

    fn map_severity_to_level(&self, severity: &str) -> String {
        match severity {
            "critical" => "ERROR".to_string(),
            "error" => "ERROR".to_string(),
            "warning" => "WARN".to_string(),
            "info" => "INFO".to_string(),
            _ => "INFO".to_string(),
        }
    }

    fn get_hostname(&self) -> String {
        hostname::get()
            .unwrap_or_else(|_| "unknown".into())
            .to_string_lossy()
            .to_string()
    }

    fn get_host_ip(&self) -> String {
        // In a real implementation, you'd get the actual IP
        "127.0.0.1".to_string()
    }

    fn extract_user_info(&self, event: &SiemEvent) -> serde_json::Value {
        let mut user_info = json!({});
        
        if let Some(username) = event.details.get("username") {
            user_info["name"] = username.clone();
        }
        
        if let Some(session_id) = event.details.get("session_id") {
            user_info["session_id"] = session_id.clone();
        }

        user_info
    }

    fn extract_network_info(&self, event: &SiemEvent) -> serde_json::Value {
        let mut network_info = json!({});
        
        if let Some(source_ip) = event.details.get("source_ip") {
            network_info["source_ip"] = source_ip.clone();
        }
        
        if let Some(destination_ip) = event.details.get("destination_ip") {
            network_info["destination_ip"] = destination_ip.clone();
        }
        
        if let Some(port) = event.details.get("port") {
            network_info["port"] = port.clone();
        }
        
        if let Some(protocol) = event.details.get("protocol") {
            network_info["protocol"] = protocol.clone();
        }

        network_info
    }

    pub async fn get_stats(&self) -> serde_json::Value {
        let last_log = self.stats.last_log_time.read().await;
        
        json!({
            "events_logged": self.stats.events_logged.load(Ordering::Relaxed),
            "errors_count": self.stats.errors_count.load(Ordering::Relaxed),
            "last_log_time": last_log.map(|t| t.to_rfc3339()),
            "configuration": {
                "stdout_enabled": self.config.logging.enable_stdout,
                "file_enabled": self.config.logging.enable_file,
                "syslog_enabled": self.config.logging.enable_syslog,
                "file_path": self.config.logging.file_path.to_string_lossy(),
            }
        })
    }
}
