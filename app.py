from fastapi import FastAPI,Form,HTTPException,status,Depends
from fastapi.security import OAuth2PasswordRequestForm,HTTPBearer
from pydantic import BaseModel
from passlib.context import CryptContext
import json
from jose import jwt
from datetime import datetime,timedelta
from verify import verify_token,verify_http_token
from dotenv import load_dotenv
import os

class Users(BaseModel):
    id:int
    username:str
    password:str
    role:str

load_dotenv()

app = FastAPI()
data = 'data.json'
pwd_context = CryptContext(schemes=['sha256_crypt'],deprecated='auto')
expire = int(os.getenv('expire',15))
ALGORITHM = os.getenv('ALGORITHM')
SECRET_KEY = os.getenv('SECRET_KEY')
httpbearer_scheme = HTTPBearer()

@app.post('/signup')
async def user_signup(payload_token:dict=Depends(verify_http_token),username:str=Form(...),password:str=Form(...),role:str=Form(...)):
    if payload_token:
        if payload_token['role'] == 'admin':
            if not os.path.exists(data) or os.path.getsize(data) == 0:
                try:
                    with open(data,'w') as f:
                        json.dump([],f)
                except json.JSONDecodeError:
                    raise HTTPException(status_code=500, detail='invalid json format')
                except FileNotFoundError:
                    raise HTTPException(status_code=404, detail='json not found')

            user_data = []
            with open(data,'r') as f:
                user_data = json.load(f)

            new_id = max([u["id"] for u in user_data],default=-1) +1
            if username == 'string' or password == 'string' or role == 'string' :
                return {"message":"this field cannot be blank"}
            hash_password = pwd_context.hash(password)
            new_data = {"id":new_id,"username":username,"password":hash_password,"role":role}

            user_data.append(new_data)

            with open(data,'w') as f:
                json.dump(user_data,f,indent=4)
            return {'message':'Successfully added'}
        raise HTTPException(status_code=403,detail="No permission")

@app.get('/')
async def view_user(payload_token:dict=Depends(httpbearer_scheme)):
    if payload_token:
        try:
            with open(data,'r') as f:
                view = json.load(f)

            if not view:
                return {"message":"Empty list"}
            return [{"id":v['id'],"username":v['username'],"role":v['role']} for v in view]
        except json.JSONDecodeError:
                raise HTTPException(status_code=500,detail='invalid json format')
        except FileNotFoundError:
            raise HTTPException(status_code=404,detail='json not found')

@app.post('/login',include_in_schema=True)
async def user_login(form:OAuth2PasswordRequestForm=Depends()):
    try:
        with open(data,'r') as f:
            view_users = json.load(f)
    except json.JSONDecodeError:
        raise HTTPException(status_code=500, detail='invalid json format')
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail='json not found')
    if_match = next((v for v in view_users if v['username']==form.username),None)

    if not if_match:
        raise HTTPException(status_code=404,detail="username not found")

    check_pwd = pwd_context.verify(form.password,if_match['password'])
    if not check_pwd:
        raise HTTPException(status_code=400,detail="incorrect password")

    expire_time = datetime.utcnow() + timedelta(minutes=expire)
    for_payload = {"id":if_match['id'],"username":if_match['username'],"role":if_match['role'],"exp":expire_time}
    user_token = jwt.encode(for_payload,SECRET_KEY,algorithm=ALGORITHM)
    return {"message":"succesfully login","token":user_token}

@app.put('/update')
def user_update(users:Users,token_payload:dict=Depends(verify_http_token)):
    if token_payload:
        user_data = []
        try:
            with open(data,'r') as f:
                user_data = json.load(f)
        except json.JSONDecodeError:
            raise HTTPException(status_code=500, detail='invalid json format')
        except FileNotFoundError:
            raise HTTPException(status_code=404, detail='json not found')

        if_match = next((u for u in user_data if users.id == u["id"]),None)

        if if_match:
            if token_payload['role'] == 'admin':
                if_match['username'] = users.username
                new_hash = pwd_context.hash(users.password)
                if_match['password'] = new_hash
                if_match['role'] = users.role

                with open(data,'w') as f:
                    json.dump(user_data,f,indent=4)

                return {"message":"update successfully"}
            raise HTTPException(status_code=403,detail='No permision, admin only')
        raise HTTPException(status_code=404,detail='user not found')
    raise HTTPException(status_code=403,detail="No permission")
@app.delete('/delete')
def user_delete(users:Users,token_payload=Depends(verify_http_token)):
    user_data = []
    try:
        with open(data,'r') as f:
            user_data = json.load(f)
    except json.JSONDecodeError:
        raise HTTPException(status_code=500, detail='invalid json format')
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail='json not found')

    if_match = next((v for v in user_data if v['id'] == users.id),None)
    if if_match:
        user_data.remove(if_match)
        with open(data,'w') as f:
            json.dump(user_data,f,indent=4)
        return {"message":"successfully deleted"}
    raise HTTPException(status_code=404,detail="id not found")

#USING ORDINARY FORM
# @app.post('/login')
# async def user_login(username:str=Form(...),password:str=Form(...)):
#     with open(data,'r') as f:
#         view_users = json.load(f)
#     if_match = next((v for v in view_users if v['username']==username),None)
#
#     if not if_match:
#         return HTTPException(status_code=404,detail="username not found")
#
#     check_pwd = pwd_context.verify(password,if_match['password'])
#     if not check_pwd:
#         return HTTPException(status_code=400,detail="username not found")
#
#     expire_time = datetime.utcnow() + timedelta(minutes=expire)
#     for_payload = {"id":if_match['id'],"username":if_match['username'],"exp":expire_time}
#     user_token = jwt.encode(for_payload,SECRET_KEY,algorithm=ALGORITHM)
#     return {"message":"succefully login","token":user_token}

# @app.put('update')
# async def user_update(id:int=Form(...),):
#     with open(data,"r") as f:
#         view_users=json.load(f)
#     if_match = next((v["id"] for v in view_users if v["id"] == id),None)
#
#     if not if_match:
#         return HTTPException(status_code=404,detail="id not found")
#
