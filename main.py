from fastapi import FastAPI, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import Column, String, create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session
from passlib.context import CryptContext
from jose import jwt
from datetime import datetime, timedelta

# ================= CONFIG =================

DATABASE_URL = "sqlite:///./test.db"  # change to postgres later
SECRET_KEY = "your_secret_key"
ALGORITHM = "HS256"

# ================= DB SETUP =================

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(bind=engine)
Base = declarative_base()

# ================= MODEL =================

class User(Base):
    __tablename__ = "users"

    username = Column(String, primary_key=True, index=True)
    password = Column(String, nullable=False)

Base.metadata.create_all(bind=engine)

# ================= SCHEMA =================

class LoginRequest(BaseModel):
    username: str
    password: str

# ================= SECURITY =================

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

def hash_password_helper(password: str):
    return pwd_context.hash(password)

def verify_password_helper(plain_password: str, hashed_password: str):
    return pwd_context.verify(plain_password, hashed_password)

def create_token_helper(data: dict):
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(hours=2)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

# ================= DEPENDENCY =================

def get_db_helper():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# ================= APP =================

app = FastAPI()

# ================= ROUTES =================

@app.post("/register")
def register_user(request: LoginRequest, db: Session = Depends(get_db_helper)):
    existing_user = db.query(User).filter(User.username == request.username).first()

    if existing_user:
        raise HTTPException(status_code=400, detail="User already exists")

    new_user = User(
        username=request.username,
        password=hash_password_helper(request.password)
    )

    db.add(new_user)
    db.commit()

    return {"message": "User registered successfully"}

@app.post("/login")
def login_user(request: LoginRequest, db: Session = Depends(get_db_helper)):
    user = db.query(User).filter(User.username == request.username).first()

    if not user:
        raise HTTPException(status_code=401, detail="Invalid username or password")

    if not verify_password_helper(request.password, user.password):
        raise HTTPException(status_code=401, detail="Invalid username or password")

    token = create_token_helper({"sub": user.username})

    return {
        "access_token": token,
        "token_type": "bearer"
    }
