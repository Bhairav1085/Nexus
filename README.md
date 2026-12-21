NetTrace-AI README
NetTrace-AI is an offline, read-only forensic triage tool. The backend runs locally on loopback, and the web interface is served separately from the ui folder. No internet connection is required.
Requirements
Python 3 installed on the machine.
Run all commands from the project folder:

First-time setup:-

Open a terminal in the project folder and run:
pip install -r requirements.txt
Launch the backend API
Open a terminal in the project folder and run:
python -m uvicorn api:app --host 127.0.0.1 --port 8000
Keep this terminal open while using the tool.
You can verify the API is running by opening http://127.0.0.1:8000/health in a browser.
Launch the web interface
Open a second terminal in the project folder and run:
python -m http.server 8080 --bind 127.0.0.1 --directory ui
Keep this terminal open as well.
Open the tool
Open a browser and go to:
http://127.0.0.1:8080/
The interface will connect to the local API at http://127.0.0.1:8000.
To stop the tool
Press Ctrl+C in both terminal windows.
