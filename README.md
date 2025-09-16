# SIEM Server

A Rust-based HTTP server that generates structured logs suitable for SIEM (Security Information and Event Management) consumption. This server creates realistic security events, network events, system events, and application events in a format that can be easily ingested by popular SIEM solutions like Splunk, ELK Stack, QRadar, or Sentinel.

## Features

- **Multiple Event Types**: Generates authentication, network, system, security, and application events
- **Structured Logging**: Outputs JSON-formatted logs compatible with SIEM systems
- **Multiple Output Formats**: Supports stdout, file, and syslog output
- **RESTful API**: HTTP endpoints to trigger log generation
- **Configurable**: TOML-based configuration for easy customization
- **Real-time Generation**: Continuous background log generation
- **Statistics**: Built-in statistics and monitoring endpoints

## Event Types

### Authentication Events
- Login success/failure
- Logout events
- Password changes
- Account lockouts
- Privilege escalation attempts

### Network Events
- Connection establishment/closure
- Port scans
- DDoS attacks
- Suspicious traffic
- Data exfiltration attempts

### System Events
- Service start/stop
- High CPU/memory usage
- Disk space warnings
- System reboots
- File system errors

### Security Events
- Malware detection
- Intrusion attempts
- Unauthorized access
- Data breaches
- Policy violations

### Application Events
- API calls
- Database queries
- Application errors
- Performance issues
- User actions

## Installation

### Prerequisites
- Rust 1.70+ (install from [rustup.rs](https://rustup.rs/))
- Cargo (comes with Rust)

### Build and Run

```bash
# Clone or download the project
cd siem-server

# Build the project
cargo build --release

# Run the server
cargo run --release

# Or run with custom configuration
cargo run --release -- --config custom-config.toml --log-level debug
```

## Configuration

The server uses a TOML configuration file (`config.toml`). A default configuration is created automatically if none exists.

```toml
[server]
host = "0.0.0.0"
port = 8080
workers = 4

[logging]
enable_stdout = true
enable_file = true
enable_syslog = false
file_path = "logs/siem-events.jsonl"
interval_seconds = 30
log_level = "info"
max_file_size_mb = 100
max_files = 10
```

### Configuration Options

- **server.host**: Server bind address
- **server.port**: Server port
- **server.workers**: Number of worker threads (optional)
- **logging.enable_stdout**: Enable console output
- **logging.enable_file**: Enable file output
- **logging.enable_syslog**: Enable syslog output
- **logging.file_path**: Path to log file
- **logging.interval_seconds**: Background generation interval
- **logging.log_level**: Log level (trace, debug, info, warn, error)

## API Endpoints

### Health Check
```bash
GET /health
```
Returns server health status.

### Generate Random Events
```bash
POST /generate
```
Generates 10 random events of various types.

### Generate Specific Event Type
```bash
POST /generate/{event_type}
```
Generates 5 events of a specific type. Supported types:
- `auth` - Authentication events
- `network` - Network events
- `system` - System events
- `security` - Security events
- `application` - Application events

### Get Statistics
```bash
GET /stats
```
Returns logging statistics and configuration.

## Example Usage

### Start the server
```bash
cargo run --release
```

### Generate events via API
```bash
# Generate random events
curl -X POST http://localhost:8080/generate

# Generate authentication events
curl -X POST http://localhost:8080/generate/auth

# Check server health
curl http://localhost:8080/health

# Get statistics
curl http://localhost:8080/stats
```

## SIEM Integration

### Log Format

The server generates logs in a structured JSON format compatible with major SIEM systems:

```json
{
  "@timestamp": "2024-01-15T10:30:00Z",
  "event": {
    "id": "550e8400-e29b-41d4-a716-446655440000",
    "type": "authentication",
    "severity": "info",
    "created": "2024-01-15T10:30:00Z",
    "kind": "event",
    "category": "authentication",
    "action": "user-login"
  },
  "source": {
    "name": "auth_service",
    "type": "siem-server",
    "version": "0.1.0"
  },
  "message": "User successfully logged in for user: admin",
  "tags": ["auth", "security"],
  "level": "INFO",
  "service": {
    "name": "siem-server",
    "version": "0.1.0"
  },
  "host": {
    "name": "siem-server-host",
    "ip": "127.0.0.1"
  },
  "user": {
    "name": "admin",
    "session_id": "session-123"
  },
  "custom": {
    "source_ip": "192.168.1.100",
    "user_agent": "Mozilla/5.0...",
    "event_name": "login_success"
  },
  "siem": {
    "event_id": "550e8400-e29b-41d4-a716-446655440000",
    "event_type": "authentication",
    "severity": "info",
    "source_system": "auth_service",
    "raw_message": "User successfully logged in for user: admin"
  }
}
```

### ELK Stack Integration

1. **Filebeat Configuration** (`filebeat.yml`):
```yaml
filebeat.inputs:
- type: log
  enabled: true
  paths:
    - /path/to/siem-server/logs/siem-events.jsonl
  json.keys_under_root: true
  json.add_error_key: true

output.elasticsearch:
  hosts: ["localhost:9200"]
  index: "siem-events-%{+yyyy.MM.dd}"

setup.kibana:
  host: "localhost:5601"
```

2. **Elasticsearch Index Template**:
```json
{
  "index_patterns": ["siem-events-*"],
  "template": {
    "mappings": {
      "properties": {
        "@timestamp": {"type": "date"},
        "event.type": {"type": "keyword"},
        "event.severity": {"type": "keyword"},
        "source.name": {"type": "keyword"},
        "host.name": {"type": "keyword"},
        "user.name": {"type": "keyword"},
        "tags": {"type": "keyword"}
      }
    }
  }
}
```

### Splunk Integration

1. **Input Configuration** (inputs.conf):
```ini
[monitor:///path/to/siem-server/logs/siem-events.jsonl]
index = siem_events
sourcetype = siem_server
```

2. **Field Extraction** (props.conf):
```ini
[siem_server]
EXTRACT-fields = ^\{"@timestamp":"(?<timestamp>[^"]+)","event":\{"id":"(?<event_id>[^"]+)","type":"(?<event_type>[^"]+)","severity":"(?<severity>[^"]+)"\}
```

### QRadar Integration

1. **Log Source Configuration**:
   - Log Source Type: Custom
   - Protocol Type: Syslog
   - Log Source Identifier: siem-server

2. **Syslog Configuration** in `config.toml`:
```toml
[logging]
enable_syslog = true
```

## Development

### Project Structure
```
siem-server/
├── src/
│   ├── main.rs          # Main server and HTTP handlers
│   ├── events.rs        # Event generation logic
│   ├── logger.rs        # Structured logging implementation
│   └── config.rs        # Configuration management
├── Cargo.toml           # Dependencies and metadata
├── config.toml          # Default configuration
└── README.md            # This file
```

### Adding New Event Types

1. Add new event type to `EventType` enum in `events.rs`
2. Implement generation logic in `generate_event_by_type()`
3. Add appropriate SIEM fields in `format_event_for_siem()`

### Customizing Log Format

Modify the `format_event_for_siem()` method in `logger.rs` to adjust the JSON structure for your specific SIEM requirements.

## License

This project is open source and available under the MIT License.

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## Troubleshooting

### Common Issues

1. **Permission denied for log file**: Ensure the log directory exists and is writable
2. **Port already in use**: Change the port in `config.toml` or kill the existing process
3. **Syslog not working**: Ensure syslog daemon is running and accessible

### Debug Mode

Run with debug logging to see detailed information:
```bash
cargo run --release -- --log-level debug
```

### Log Rotation

The server supports basic log rotation through configuration:
- `max_file_size_mb`: Maximum file size before rotation
- `max_files`: Maximum number of rotated files to keep
