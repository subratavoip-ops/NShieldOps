#!/usr/bin/env python3
import argparse
import hashlib
import json
import logging
import os
import platform
import socket
import sys
import time
import uuid
import subprocess
from pathlib import Path
import threading
import psutil
import requests
import geocoder

STATE_FILE = Path.home() / ".nshieldops" / "agent.json"
LOG_FILE = Path.home() / ".nshieldops" / "agent.log"
HEARTBEAT_INTERVAL = 15
SEC_EVENT_CHECK_INTERVAL = 60

LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
logging.basicConfig(
    filename=str(LOG_FILE),
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)

def get_metrics():
    vm = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    try:
        g = geocoder.ip('me')
        lat, lng = g.latlng if g.latlng else (0.0, 0.0)
    except Exception:
        lat, lng = 0.0, 0.0

    return {
        "cpu": psutil.cpu_percent(interval=None), 
        "mem": vm.percent, 
        "disk": disk.percent, 
        "uptime": int(time.time() - psutil.boot_time()),
        "latitude": lat, 
        "longitude": lng 
    }

def check_security_events(state):
    url = f"{state['base_url']}/api/assets/events"
    headers = {"Authorization": f"Bearer {state['token']}", "Content-Type": "application/json"}
    system = platform.system()
    
    logging.info(f"Security monitor started for {system}.")

    while True:
        try:
            failed_count = 0
            detail = ""
            
            if system == "Linux":
                cmd = "journalctl -u ssh -u sshd --since '1 minute ago' | grep -i 'Failed password' | wc -l"
                result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
                if result.returncode == 0:
                    failed_count = int(result.stdout.strip())
                    if failed_count > 0:
                        detail = f"Detected {failed_count} failed SSH login attempts in the last minute."
                
            elif system == "Windows":
                cmd = 'wevtutil qe Security /q:"*[System[(EventID=4625) and TimeCreated[timediff(@SystemTime) <= 60000]]]" /f:text /c:1'
                result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
                if result.returncode == 0 and result.stdout:
                    failed_count = 1
                    detail = "Detected failed Windows logon attempt in the last minute."

            if failed_count >= 3: 
                logging.warning(f"Security Alert: {detail}")
                requests.post(url, json={"type": "auth_failure", "severity": "high", "detail": detail}, headers=headers, timeout=10)
                
        except Exception as e:
            logging.error(f"Security monitor error: {e}")
            
        time.sleep(SEC_EVENT_CHECK_INTERVAL)

def run_heartbeat():
    if not STATE_FILE.exists():
        logging.error("No credentials found. Please enroll first.")
        return False
        
    with open(STATE_FILE, "r") as f:
        state = json.load(f)
        
    url = f"{state['base_url']}/api/heartbeat"
    headers = {"Authorization": f"Bearer {state['token']}", "Content-Type": "application/json"}
    
    threading.Thread(target=check_security_events, args=(state,), daemon=True).start()
    
    logging.info("Starting background heartbeat loop.")
    while True:
        try:
            metrics = get_metrics()
            resp = requests.post(url, json=metrics, headers=headers, timeout=10)
            if resp.status_code == 200:
                logging.info(f"Heartbeat OK - CPU: {metrics['cpu']}% | RAM: {metrics['mem']}%")
            elif resp.status_code in [401, 403]:
                logging.error("Token rejected by server.")
                return False
        except requests.exceptions.RequestException as e:
            logging.warning(f"Network error: {e}")
            
        for _ in range(HEARTBEAT_INTERVAL):
            time.sleep(1)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--token", help="Asset Token from browser installer")
    group.add_argument("--start", action="store_true", help="Start using existing saved token")
    parser.add_argument("--server", help="SOC Server URL")
    args = parser.parse_args()
    
    if args.token and args.server:
        STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(STATE_FILE, "w") as f:
            json.dump({"token": args.token, "base_url": args.server, "asset_id": "unknown"}, f)
        os.chmod(STATE_FILE, 0o600)
        print("[+] Token saved. Starting heartbeat...")
        run_heartbeat()
    elif args.start:
        run_heartbeat()