"""Shared validation for uploads consumed by the email endpoints."""

from fastapi import HTTPException, UploadFile


MAX_EMAIL_BYTES = 10_000_000


async def read_email_upload(file: UploadFile) -> bytes:
    if not file.filename:
        raise HTTPException(400, "Filename not provided")
    content = await file.read(MAX_EMAIL_BYTES + 1)
    if not content:
        raise HTTPException(400, "Empty file")
    if len(content) > MAX_EMAIL_BYTES:
        raise HTTPException(413, "File too large")
    return content


class RequestSizeLimit:
    """Bound request bodies before multipart parsing or JSON validation."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        from starlette.datastructures import Headers
        from starlette.responses import JSONResponse

        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        media_type = headers.get("content-type", "").partition(";")[0].strip().lower()
        limit = MAX_EMAIL_BYTES + 64 * 1024 if media_type == "multipart/form-data" else 64 * 1024
        declared_size = headers.get("content-length")
        if declared_size is not None:
            try:
                size = int(declared_size)
            except ValueError:
                await JSONResponse({"detail": "Invalid Content-Length"}, status_code=400)(scope, receive, send)
                return
            if size > limit:
                await JSONResponse({"detail": "Request body too large"}, status_code=413)(scope, receive, send)
                return

        received = 0

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    raise HTTPException(413, "Request body too large")
            return message

        await self.app(scope, limited_receive, send)
