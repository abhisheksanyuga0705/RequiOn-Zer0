import sys
from pathlib import Path

# Add the 'src' directory to Python's module search path
sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from watchers.file_sentinel import start_sentinel

def main():
    # Automatically locate the user's Downloads directory
    downloads_path = Path.home() / "Downloads"

    # Fallback safety: If Downloads doesn't exist, create a local test folder
    if not downloads_path.exists():
        downloads_path = Path(__file__).resolve().parent / "downloads"
        downloads_path.mkdir(exist_ok=True)

    # Launch the sentinel loop
    start_sentinel(downloads_path)

if __name__ == "__main__":
    main()