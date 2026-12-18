from fastapi import FastAPI

app = FastAPI(title="SOC Incident Response Automation")


@app.get("/health")
def health():
    return {"status": "ok"}
