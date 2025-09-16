#!/bin/bash

# Test script for SIEM Server
echo "Starting SIEM Server test..."

# Start the server in the background
echo "Starting server..."
cargo run --release &
SERVER_PID=$!

# Wait for server to start
sleep 3

# Test endpoints
echo "Testing health endpoint..."
curl -s http://localhost:8080/health | jq .

echo -e "\nTesting stats endpoint..."
curl -s http://localhost:8080/stats | jq .

echo -e "\nTesting random event generation..."
curl -s -X POST http://localhost:8080/generate | jq .

echo -e "\nTesting authentication event generation..."
curl -s -X POST http://localhost:8080/generate/auth | jq .

echo -e "\nTesting network event generation..."
curl -s -X POST http://localhost:8080/generate/network | jq .

echo -e "\nTesting security event generation..."
curl -s -X POST http://localhost:8080/generate/security | jq .

echo -e "\nTesting system event generation..."
curl -s -X POST http://localhost:8080/generate/system | jq .

echo -e "\nTesting application event generation..."
curl -s -X POST http://localhost:8080/generate/application | jq .

echo -e "\nChecking log file..."
if [ -f "logs/siem-events.jsonl" ]; then
    echo "Log file exists. Last 3 entries:"
    tail -3 logs/siem-events.jsonl | jq .
else
    echo "Log file not found"
fi

# Stop the server
echo -e "\nStopping server..."
kill $SERVER_PID
wait $SERVER_PID 2>/dev/null

echo "Test completed!"
