import os
import requests
from dotenv import load_dotenv

load_dotenv(override=True)
api_key = os.getenv("GOOGLE_API_KEY")

url = f"https://generativelanguage.googleapis.com/v1beta/models?key={api_key}"
response = requests.get(url)
data = response.json()

if "models" in data:
    for model in data["models"]:
        if "embedContent" in model.get("supportedGenerationMethods", []):
            print("SUPPORTED EMBEDDING MODEL:", model["name"])
else:
    print("ERROR:", data)
