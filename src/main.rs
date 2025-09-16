use anyhow::Result;
use clap::Parser;
use log::{info, error};
use serde_json::json;
use std::sync::Arc;
use warp::Filter;

mod events;
mod logger;
mod config;

use events::{EventGenerator, EventType};
use logger::SiemLogger;
use config::Config;

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Configuration file path
    #[arg(short, long, default_value = "config.toml")]
    config: String,
    
    /// Log level
    #[arg(short, long, default_value = "info")]
    log_level: String,
}

#[derive(Clone)]
struct AppState {
    event_generator: Arc<EventGenerator>,
    siem_logger: Arc<SiemLogger>,
    config: Arc<Config>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    
    // Initialize logging
    env_logger::Builder::from_default_env()
        .filter_level(match args.log_level.as_str() {
            "trace" => log::LevelFilter::Trace,
            "debug" => log::LevelFilter::Debug,
            "info" => log::LevelFilter::Info,
            "warn" => log::LevelFilter::Warn,
            "error" => log::LevelFilter::Error,
            _ => log::LevelFilter::Info,
        })
        .init();

    info!("Starting SIEM Server...");

    // Load configuration
    let config = Arc::new(Config::load(&args.config)?);
    info!("Configuration loaded from: {}", args.config);

    // Initialize SIEM logger
    let siem_logger = Arc::new(SiemLogger::new(&config)?);
    info!("SIEM Logger initialized");

    // Initialize event generator
    let event_generator = Arc::new(EventGenerator::new((*config).clone()));
    info!("Event generator initialized");

    let app_state = AppState {
        event_generator,
        siem_logger,
        config,
    };

    // Start background log generation
    let state_clone = app_state.clone();
    tokio::spawn(async move {
        generate_continuous_logs(state_clone).await;
    });

    // Define routes
    let health = warp::path("health")
        .and(warp::get())
        .map(|| warp::reply::json(&json!({"status": "healthy", "service": "siem-server"})));

    let generate_logs = warp::path("generate")
        .and(warp::post())
        .and(with_state(app_state.clone()))
        .and_then(generate_logs_handler);

    let generate_specific = warp::path("generate")
        .and(warp::path::param::<String>())
        .and(warp::post())
        .and(with_state(app_state.clone()))
        .and_then(generate_specific_logs_handler);

    let get_stats = warp::path("stats")
        .and(warp::get())
        .and(with_state(app_state.clone()))
        .and_then(get_stats_handler);

    let routes = health
        .or(generate_logs)
        .or(generate_specific)
        .or(get_stats)
        .with(warp::cors().allow_any_origin().allow_headers(vec!["content-type"]).allow_methods(vec!["GET", "POST"]));

    let port = app_state.config.server.port;
    info!("Starting server on port {}", port);
    
    warp::serve(routes)
        .run(([0, 0, 0, 0], port))
        .await;

    Ok(())
}

fn with_state(state: AppState) -> impl Filter<Extract = (AppState,), Error = std::convert::Infallible> + Clone {
    warp::any().map(move || state.clone())
}

async fn generate_logs_handler(state: AppState) -> Result<impl warp::Reply, warp::Rejection> {
    let events = state.event_generator.generate_random_events(10).await;
    
    for event in events {
        if let Err(e) = state.siem_logger.log_event(&event).await {
            error!("Failed to log event: {}", e);
        }
    }

    Ok(warp::reply::json(&json!({
        "message": "Generated 10 random events",
        "timestamp": chrono::Utc::now().to_rfc3339()
    })))
}

async fn generate_specific_logs_handler(
    event_type: String,
    state: AppState,
) -> Result<Box<dyn warp::Reply>, warp::Rejection> {
    let event_type = match event_type.as_str() {
        "auth" => EventType::Authentication,
        "network" => EventType::Network,
        "system" => EventType::System,
        "security" => EventType::Security,
        "application" => EventType::Application,
        _ => return Ok(Box::new(warp::reply::with_status(
            warp::reply::json(&json!({"error": "Invalid event type"})),
            warp::http::StatusCode::BAD_REQUEST,
        ))),
    };

    let events = state.event_generator.generate_events_by_type(event_type.clone(), 5).await;
    
    for event in events {
        if let Err(e) = state.siem_logger.log_event(&event).await {
            error!("Failed to log event: {}", e);
        }
    }

    Ok(Box::new(warp::reply::json(&json!({
        "message": format!("Generated 5 {:?} events", event_type),
        "timestamp": chrono::Utc::now().to_rfc3339()
    }))))
}

async fn get_stats_handler(state: AppState) -> Result<impl warp::Reply, warp::Rejection> {
    let stats = state.siem_logger.get_stats().await;
    Ok(warp::reply::json(&stats))
}

async fn generate_continuous_logs(state: AppState) {
    let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(
        state.config.logging.interval_seconds
    ));

    loop {
        interval.tick().await;
        
        let events = state.event_generator.generate_random_events(3).await;
        
        for event in events {
            if let Err(e) = state.siem_logger.log_event(&event).await {
                error!("Failed to log event: {}", e);
            }
        }
        
        info!("Generated {} continuous events", 3);
    }
}
