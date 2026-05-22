#!/bin/bash

# Usage: ./run.sh /path/to/apk

APK_PATH=$1

if [ -z "$APK_PATH" ]; then
    echo "Usage: $0 <path_to_apk>"
    exit 1
fi

# Create venv if it doesn't exist
if [ ! -d "venv" ]; then
    echo "Creating virtual environment..."
    python3 -m venv venv
fi

# Activate venv
source venv/bin/activate

# Install dependencies
echo "Installing dependencies..."
pip install -r requirements.txt --quiet

# Run the script
python3 fetch_sub.py "$APK_PATH"

# Deactivate
deactivate
