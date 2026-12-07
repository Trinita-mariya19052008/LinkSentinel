print("my security website is starting")
from difflib import SequenceMatcher
import ipaddress
import psutil
from flask import Flask,render_template,request
from urllib.parse import urlparse
app=Flask(__name__)
@app.route("/")
def home():
    return render_template("index.html",result=None)
@app.route("/keylogger")
def keylogger():
    suspicious_processes=[]
    keywords=["keylogger","keylog","pynput","pykeylogger","logkeys"]
    for process in psutil.process_iter(["pid","name"]):
        try:
            name=process.info["name"] or ""
            if any(word in name.lower() for word in keywords):
                suspicious_processes.append({
                    "pid":process.info["pid"],
                    "name":name})
        except(psutil.NosuchProcess,psutil.AccessDenied):
            continue
    return render_template("keylogger.html",processes=suspicious_processes)
@app.route("/check",
methods=["POST"])
def check():
    print("CONTENT TYPE:",request.content_type)
    print("RAW DATA:",request.get_data(as_text=True))
    print("FORM DATA:",request.form.to_dict())
    risk_score=0
    safety_score=100
    risk_level="LOW RISK"
    result=" "
    warnings=[]
    username=request.form.get("username","").strip()
    email_link=request.form.get("email_link","").strip()
    print("FORM DATA:",request.form)
    print("USERNAME:",username)
    print("EMAIL LINK:",email_link)
    suspicious_words=["login","verify","password","banking","free","update"]
    if not username or not email_link:
        result="Please enter your name and email link."
    else:
        parsed=urlparse(email_link)
        if parsed.scheme not in("http","https")or not parsed.hostname:
            result=("Invalid URL.Enter a complete HTTP or HTTPS link.")
        else:
            hostname=parsed.hostname.lower()
            domain_name=hostname.removeprefix("www.").split(".")[0]
            known_brands=["google","amazon","snapdeal","meesho","purple","nykaa","flipkart","tata","microsoft","Instagram","PayPal"]
            for brand in known_brands:
                similarity=SequenceMatcher(None,domain_name,brand).ratio()
                if domain_name!=brand and similarity>=0.75:
                    warnings.append("Domain name does not similar to " + brand + " brand name.")
            if any(char.isdigit() for char in hostname):
                warnings.append("WARNING:Numbers found in the domain name.This may be a suspicious look-alike domain.")
            if parsed.scheme!="https":
                warnings.append("Link does not use https.")         
            suspicious_words=["login","verify","password","banking","free","update","bank"] 
            for word in suspicious_words:
                if word in email_link.lower():
                    warnings.append("Suspicious word found:" + word)
            try:
                ipaddress.ip_address(hostname)
                warnings.append("The Link uses an IP address instead of a domain name.")
            except ValueError:
                pass
            if "@" in parsed.netloc:
                warnings.append("Unusual @ symbol found in the link.")
            risk_score=0
            safety_score=100
            risk_level="LOW RISK"
            if warnings:
                risk_score=0
                if "Link does not use HTTPS." in warnings:
                    risk_score+=50
                if any("Suspicious word found:" in w for w in warnings):
                    risk_score+=50
                if any("Numbers found" in w for w in warnings):
                    risk_score+=40
                if any("IP address" in w for w in warnings):
                    risk_score+=60
                if any("@ symbol" in w for w in warnings):
                    risk_score+=35
                if any("does not similar to" in w for w in warnings):
                    risk_score+=60
                risk_score=min(risk_score,100)
                safety_score=100-risk_score
                if risk_score>=60:
                    risk_level="HIGH RISK"
                elif risk_score>=30:
                    risk_level="MEDIUM RISK"
                else:
                    risk_level="LOW RISK"
                result=("Hello "+ username +"! Risk Score: "+str(risk_score) + "%" + " | Safety Score: " + str(safety_score) + "%" + " | " + risk_level)
            else:
                result=("Hello " + username + "! No obvious suspicious indicators found. ")
    print("RESULT:",result)
    return render_template("index.html",result=result,risk_score=risk_score,safety_score=safety_score,risk_level=risk_level,warnings=warnings)
if __name__== "__main__":
    print("FLASK IS STARTING.....")
    app.run(debug=True) 