use chrono::{DateTime, Utc};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum EventType {
    Authentication,
    Network,
    System,
    Security,
    Application,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiemEvent {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub event_type: String,
    pub severity: String,
    pub source: String,
    pub message: String,
    pub details: HashMap<String, serde_json::Value>,
    pub tags: Vec<String>,
}

pub struct EventGenerator {
    config: crate::config::Config,
}

impl EventGenerator {
    pub fn new(config: crate::config::Config) -> Self {
        Self { config }
    }

    pub async fn generate_random_events(&self, count: usize) -> Vec<SiemEvent> {
        let mut events = Vec::new();
        let event_types = vec![
            EventType::Authentication,
            EventType::Network,
            EventType::System,
            EventType::Security,
            EventType::Application,
        ];

        for _ in 0..count {
            let event_type = event_types[rand::thread_rng().gen_range(0..event_types.len())].clone();
            events.push(self.generate_event_by_type(event_type).await);
        }

        events
    }

    pub async fn generate_events_by_type(&self, event_type: EventType, count: usize) -> Vec<SiemEvent> {
        let mut events = Vec::new();
        for _ in 0..count {
            events.push(self.generate_event_by_type(event_type.clone()).await);
        }
        events
    }

    async fn generate_event_by_type(&self, event_type: EventType) -> SiemEvent {
        match event_type {
            EventType::Authentication => self.generate_auth_event().await,
            EventType::Network => self.generate_network_event().await,
            EventType::System => self.generate_system_event().await,
            EventType::Security => self.generate_security_event().await,
            EventType::Application => self.generate_application_event().await,
        }
    }

    async fn generate_auth_event(&self) -> SiemEvent {
        let mut rng = rand::thread_rng();
        let auth_events = vec![
            ("login_success", "info", "User successfully logged in"),
            ("login_failed", "warning", "Failed login attempt"),
            ("logout", "info", "User logged out"),
            ("password_change", "info", "Password changed successfully"),
            ("account_locked", "error", "Account locked due to multiple failed attempts"),
            ("privilege_escalation", "critical", "Privilege escalation detected"),
        ];

        let (event_name, severity, message) = auth_events[rng.gen_range(0..auth_events.len())];
        let user = self.generate_username();
        let ip = self.generate_ip_address();
        let user_agent = self.generate_user_agent();

        let mut details = HashMap::new();
        details.insert("username".to_string(), serde_json::Value::String(user.clone()));
        details.insert("source_ip".to_string(), serde_json::Value::String(ip));
        details.insert("user_agent".to_string(), serde_json::Value::String(user_agent));
        details.insert("session_id".to_string(), serde_json::Value::String(Uuid::new_v4().to_string()));
        details.insert("event_name".to_string(), serde_json::Value::String(event_name.to_string()));

        SiemEvent {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            event_type: "authentication".to_string(),
            severity: severity.to_string(),
            source: "auth_service".to_string(),
            message: format!("{} for user: {}", message, user),
            details,
            tags: vec!["auth".to_string(), "security".to_string()],
        }
    }

    async fn generate_network_event(&self) -> SiemEvent {
        let mut rng = rand::thread_rng();
        let network_events = vec![
            ("connection_established", "info", "New network connection established"),
            ("connection_closed", "info", "Network connection closed"),
            ("port_scan", "warning", "Port scan detected"),
            ("ddos_attack", "critical", "DDoS attack detected"),
            ("suspicious_traffic", "warning", "Suspicious network traffic detected"),
            ("data_exfiltration", "critical", "Potential data exfiltration detected"),
        ];

        let (event_name, severity, message) = network_events[rng.gen_range(0..network_events.len())];
        let src_ip = self.generate_ip_address();
        let dst_ip = self.generate_ip_address();
        let port = rng.gen_range(1..65536);
        let protocol = ["TCP", "UDP", "ICMP"][rng.gen_range(0..3)];

        let mut details = HashMap::new();
        details.insert("source_ip".to_string(), serde_json::Value::String(src_ip.clone()));
        details.insert("destination_ip".to_string(), serde_json::Value::String(dst_ip.clone()));
        details.insert("port".to_string(), serde_json::Value::Number(port.into()));
        details.insert("protocol".to_string(), serde_json::Value::String(protocol.to_string()));
        details.insert("bytes_transferred".to_string(), serde_json::Value::Number(rng.gen_range(100..1000000).into()));
        details.insert("event_name".to_string(), serde_json::Value::String(event_name.to_string()));

        SiemEvent {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            event_type: "network".to_string(),
            severity: severity.to_string(),
            source: "firewall".to_string(),
            message: format!("{} from {} to {}:{}", message, src_ip, dst_ip, port),
            details,
            tags: vec!["network".to_string(), "firewall".to_string()],
        }
    }

    async fn generate_system_event(&self) -> SiemEvent {
        let mut rng = rand::thread_rng();
        let system_events = vec![
            ("service_started", "info", "Service started successfully"),
            ("service_stopped", "warning", "Service stopped"),
            ("high_cpu_usage", "warning", "High CPU usage detected"),
            ("low_disk_space", "error", "Low disk space warning"),
            ("system_reboot", "info", "System reboot initiated"),
            ("file_system_error", "error", "File system error detected"),
        ];

        let (event_name, severity, message) = system_events[rng.gen_range(0..system_events.len())];
        let hostname = self.generate_hostname();
        let service = ["nginx", "apache", "mysql", "redis", "postgresql"][rng.gen_range(0..5)];

        let mut details = HashMap::new();
        details.insert("hostname".to_string(), serde_json::Value::String(hostname.clone()));
        details.insert("service".to_string(), serde_json::Value::String(service.to_string()));
        details.insert("cpu_usage".to_string(), serde_json::Value::Number(rng.gen_range(0..100).into()));
        details.insert("memory_usage".to_string(), serde_json::Value::Number(rng.gen_range(0..100).into()));
        details.insert("disk_usage".to_string(), serde_json::Value::Number(rng.gen_range(0..100).into()));
        details.insert("event_name".to_string(), serde_json::Value::String(event_name.to_string()));

        SiemEvent {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            event_type: "system".to_string(),
            severity: severity.to_string(),
            source: "system_monitor".to_string(),
            message: format!("{} on host: {}", message, hostname),
            details,
            tags: vec!["system".to_string(), "monitoring".to_string()],
        }
    }

    async fn generate_security_event(&self) -> SiemEvent {
        let mut rng = rand::thread_rng();
        let security_events = vec![
            ("malware_detected", "critical", "Malware detected on system"),
            ("intrusion_attempt", "critical", "Intrusion attempt detected"),
            ("unauthorized_access", "error", "Unauthorized access attempt"),
            ("data_breach", "critical", "Potential data breach detected"),
            ("policy_violation", "warning", "Security policy violation"),
            ("vulnerability_scan", "info", "Vulnerability scan completed"),
        ];

        let (event_name, severity, message) = security_events[rng.gen_range(0..security_events.len())];
        let hostname = self.generate_hostname();
        let threat_level = ["low", "medium", "high", "critical"][rng.gen_range(0..4)];

        let mut details = HashMap::new();
        details.insert("hostname".to_string(), serde_json::Value::String(hostname.clone()));
        details.insert("threat_level".to_string(), serde_json::Value::String(threat_level.to_string()));
        details.insert("threat_type".to_string(), serde_json::Value::String(event_name.to_string()));
        details.insert("affected_files".to_string(), serde_json::Value::Number(rng.gen_range(0..50).into()));
        details.insert("event_name".to_string(), serde_json::Value::String(event_name.to_string()));

        SiemEvent {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            event_type: "security".to_string(),
            severity: severity.to_string(),
            source: "security_scanner".to_string(),
            message: format!("{} on host: {}", message, hostname),
            details,
            tags: vec!["security".to_string(), "threat".to_string()],
        }
    }

    async fn generate_application_event(&self) -> SiemEvent {
        let mut rng = rand::thread_rng();
        let app_events = vec![
            ("api_call", "info", "API endpoint called"),
            ("database_query", "info", "Database query executed"),
            ("error_occurred", "error", "Application error occurred"),
            ("performance_issue", "warning", "Performance issue detected"),
            ("user_action", "info", "User performed action"),
            ("configuration_change", "info", "Configuration changed"),
        ];

        let (event_name, severity, message) = app_events[rng.gen_range(0..app_events.len())];
        let endpoint = ["/api/users", "/api/orders", "/api/products", "/api/auth"][rng.gen_range(0..4)];
        let method = ["GET", "POST", "PUT", "DELETE"][rng.gen_range(0..4)];
        let response_code = [200, 201, 400, 401, 403, 404, 500][rng.gen_range(0..7)];

        let mut details = HashMap::new();
        details.insert("endpoint".to_string(), serde_json::Value::String(endpoint.to_string()));
        details.insert("method".to_string(), serde_json::Value::String(method.to_string()));
        details.insert("response_code".to_string(), serde_json::Value::Number(response_code.into()));
        details.insert("response_time_ms".to_string(), serde_json::Value::Number(rng.gen_range(10..2000).into()));
        details.insert("user_id".to_string(), serde_json::Value::String(Uuid::new_v4().to_string()));
        details.insert("event_name".to_string(), serde_json::Value::String(event_name.to_string()));

        SiemEvent {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            event_type: "application".to_string(),
            severity: severity.to_string(),
            source: "web_application".to_string(),
            message: format!("{} {} {}", method, endpoint, message),
            details,
            tags: vec!["application".to_string(), "api".to_string()],
        }
    }

    fn generate_username(&self) -> String {
        let usernames = ["admin", "user1", "john.doe", "jane.smith", "test.user", "service.account"];
        usernames[rand::thread_rng().gen_range(0..usernames.len())].to_string()
    }

    fn generate_ip_address(&self) -> String {
        let mut rng = rand::thread_rng();
        format!("{}.{}.{}.{}", 
            rng.gen_range(1..255), 
            rng.gen_range(1..255), 
            rng.gen_range(1..255), 
            rng.gen_range(1..255)
        )
    }

    fn generate_user_agent(&self) -> String {
        let user_agents = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
            "curl/7.68.0",
            "PostmanRuntime/7.26.8",
        ];
        user_agents[rand::thread_rng().gen_range(0..user_agents.len())].to_string()
    }

    fn generate_hostname(&self) -> String {
        let hostnames = ["web-server-01", "db-server-02", "api-gateway", "load-balancer", "monitoring-server"];
        hostnames[rand::thread_rng().gen_range(0..hostnames.len())].to_string()
    }
}
