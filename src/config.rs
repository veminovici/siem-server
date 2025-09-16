use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub server: ServerConfig,
    pub logging: LoggingConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub workers: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingConfig {
    pub enable_stdout: bool,
    pub enable_file: bool,
    pub enable_syslog: bool,
    pub file_path: PathBuf,
    pub interval_seconds: u64,
    pub log_level: String,
    pub max_file_size_mb: Option<u64>,
    pub max_files: Option<u32>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server: ServerConfig {
                host: "0.0.0.0".to_string(),
                port: 8080,
                workers: None,
            },
            logging: LoggingConfig {
                enable_stdout: true,
                enable_file: true,
                enable_syslog: false,
                file_path: PathBuf::from("logs/siem-events.jsonl"),
                interval_seconds: 30,
                log_level: "info".to_string(),
                max_file_size_mb: Some(100),
                max_files: Some(10),
            },
        }
    }
}

impl Config {
    pub fn load(config_path: &str) -> Result<Self> {
        if std::path::Path::new(config_path).exists() {
            let config_str = std::fs::read_to_string(config_path)?;
            let config: Config = toml::from_str(&config_str)?;
            Ok(config)
        } else {
            // Create default config file if it doesn't exist
            let default_config = Config::default();
            let config_str = toml::to_string_pretty(&default_config)?;
            std::fs::write(config_path, config_str)?;
            println!("Created default configuration file: {}", config_path);
            Ok(default_config)
        }
    }

    pub fn save(&self, config_path: &str) -> Result<()> {
        let config_str = toml::to_string_pretty(self)?;
        std::fs::write(config_path, config_str)?;
        Ok(())
    }
}
