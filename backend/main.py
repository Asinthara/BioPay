from fastapi import FastAPI

app = FastAPI(title="BIOPAY")

@app.get("/")
def home():
    return {"message": "BIOPAY server running"}