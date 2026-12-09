import jwt
from django.conf import settings


def issue(user_id: int) -> str:
    return jwt.encode({"uid": user_id}, settings.SECRET_KEY, algorithm="HS256")
