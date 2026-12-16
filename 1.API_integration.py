import sys
API_KEY = "YOUR_MANAGEMENT_API_KEY"
BASE_URL = "https://api.staging.security.cisco.com"

print(f"Python version: {sys.version}")
print(f"Python executable: {sys.executable}")
# Check if Python 3.11+ is installed
if sys.version_info >= (3, 11):
    print("✅ Python version is compatible!")
else:
    print("⚠️ Python 3.11+ is recommended. Please upgrade if possible.")