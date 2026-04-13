@echo off
echo Starting Cyber IDS Project...

echo Starting Packet Sniffer...
start cmd /k python packet_sniffer.py

echo Starting Dashboard...
start cmd /k python -m streamlit run dashboard.py

echo Starting Attack Simulator...
timeout /t 5
start cmd /k python attack_simulator.py

echo Project started successfully!
pause