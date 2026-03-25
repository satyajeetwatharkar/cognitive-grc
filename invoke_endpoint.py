import requests

url = "http://localhost:8000/api/run_audit"
data = {
    "run_aws": "true",
    "run_github": "true",
    "run_access_reconciliation": "true",
    "run_vendors": "true",
}
try:
    response = requests.post(url, data=data)
    print("Status Code:", response.status_code)
    print("Response JSON:", response.json())
except Exception as e:
    print("Failed to run request:", e)
