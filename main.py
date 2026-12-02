import sys
import queue
import threading
from pathlib import Path

# Add project root to Python's module search path
sys.path.insert(0, str(Path(__file__).resolve().parent))

from src.watchers.file_sentinel import start_sentinel
from src.ui.dashboard import SentinelDashboard

def main():
    # Automatically locate the user's Downloads directory
    downloads_path = Path.home() / "Downloads"

    # Fallback safety: If Downloads doesn't exist, create a local test folder
    if not downloads_path.exists():
        downloads_path = Path(__file__).resolve().parent / "downloads"
        downloads_path.mkdir(exist_ok=True)

    # 1. Create the thread-safe memory pipe
    event_queue = queue.Queue()
    # 2. Spawn the background file watcher thread
    watcher_thread = threading.Thread(
        target=start_sentinel,
        args=(downloads_path, event_queue),
        daemon=True
    )
    watcher_thread.start()
    # 3. Launch the GUI on the Main Thread
    app = SentinelDashboard(event_queue=event_queue, monitored_path=str(downloads_path))
    app.mainloop()

if __name__ == "__main__":
    main()