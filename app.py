from flask import Flask, request
from twilio.twiml.messaging_response import MessagingResponse
import requests
import time

app = Flask(__name__)

VT_API_KEY = 'ad60a60cd6ade926bdf3c4de7db0f1d5b142414059d0ead2a5a719428fce55df'  # Replace this with your actual key

def check_link_virustotal(url):
    scan_url = "https://www.virustotal.com/api/v3/urls"
    headers = {"x-apikey": VT_API_KEY}

    response = requests.post(scan_url, headers=headers, data={"url": url})
    if response.status_code != 200:
        return "⚠️ Error while scanning. Try again."

    analysis_id = response.json()["data"]["id"]
    time.sleep(5)

    result = requests.get(
        f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
        headers=headers
    ).json()

    stats = result["data"]["attributes"]["stats"]
    if stats["malicious"] > 0:
        return "🚫 Malicious Link Detected!"
    elif stats["suspicious"] > 0:
        return "⚠️ Suspicious Link - Be Cautious!"
    else:
        return "✅ This Link Seems Safe."

@app.route("/whatsapp", methods=["POST"])
def whatsapp_bot():
    incoming_msg = request.values.get("Body", "").strip()
    resp = MessagingResponse()
    msg = resp.message()

    if "http" in incoming_msg:
        reply = check_link_virustotal(incoming_msg)
    else:
        reply = "Please send a valid URL to scan."

    msg.body(reply)
    return str(resp)

if __name__ == "__main__":
    app.run()
