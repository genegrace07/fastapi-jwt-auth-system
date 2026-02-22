from fastapi.security import OAuth2PasswordBearer,HTTPBearer,HTTPAuthorizationCredentials
from fastapi import Depends,HTTPException
from jose import jwt
from dotenv import load_dotenv
import os

bearer_scheme = OAuth2PasswordBearer(tokenUrl='/login')
httpbearer_scheme = HTTPBearer()
load_dotenv()
ALGORITHM = os.getenv('ALGORITHM')
SECRET_KEY = os.getenv('SECRET_KEY')
def verify_token(token:str=Depends(bearer_scheme)):
    try:
        decode_token = jwt.decode(token,SECRET_KEY,algorithms=[ALGORITHM])
        return decode_token
    except Exception as e:
        raise HTTPException(status_code=401,detail=str(e))

def verify_http_token(credential:HTTPAuthorizationCredentials=Depends(httpbearer_scheme)):
    token = credential.credentials
    try:
        decode_token = jwt.decode(token,SECRET_KEY,algorithms=[ALGORITHM])
        return decode_token
    except Exception as e:
        raise HTTPException(status_code=401,detail=str(e))