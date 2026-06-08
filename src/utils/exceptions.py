from fastapi import Request
from fastapi.responses import JSONResponse
from typing import Any, Dict, Optional

class APIException(Exception):
    def __init__(self, status_code: int, message: str, details: Optional[Any] = None):
        super().__init__(message)
        self.status_code = status_code
        self.message = message
        self.details = details

class BadRequestException(APIException):
    def __init__(self, message: str = "Bad Request", details: Optional[Any] = None):
        super().__init__(400, message, details)

class UnauthorizedException(APIException):
    def __init__(self, message: str = "Unauthorized", details: Optional[Any] = None):
        super().__init__(401, message, details)

class NotFoundException(APIException):
    def __init__(self, message: str = "Resource Not Found", details: Optional[Any] = None):
        super().__init__(404, message, details)

class InternalServerErrorException(APIException):
    def __init__(self, message: str = "Internal Server Error", details: Optional[Any] = None):
        super().__init__(500, message, details)

async def api_exception_handler(request: Request, exc: APIException) -> JSONResponse:
    content: Dict[str, Any] = {
        "status": "error",
        "message": exc.message
    }
    if exc.details is not None:
        content["details"] = exc.details
        
    return JSONResponse(
        status_code=exc.status_code,
        content=content
    )

async def generic_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    return JSONResponse(
        status_code=500,
        content={
            "status": "error",
            "message": "An unexpected error occurred.",
            "details": str(exc)
        }
    )
