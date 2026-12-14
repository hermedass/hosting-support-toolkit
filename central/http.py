"""Bound memory consumed by untrusted API bodies, including chunked uploads."""
from starlette.responses import JSONResponse


class BodyLimit:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"]!="http" or scope["method"] not in {"POST","PUT","PATCH"}:
            return await self.app(scope, receive, send)
        limit = 8*1024*1024 if scope["path"]=="/api/v1/agent/batches" else 256*1024
        headers = dict(scope.get("headers",[]))
        length = headers.get(b"content-length")
        if length and (not length.isdigit() or len(length)>10 or int(length)>limit):
            return await JSONResponse({"code":413,"detail":"Request too large"},413)(scope,receive,send)
        chunks = bytearray()
        while True:
            message = await receive()
            if message["type"]=="http.disconnect":
                return
            chunks.extend(message.get("body",b""))
            if len(chunks)>limit:
                return await JSONResponse({"code":413,"detail":"Request too large"},413)(scope,receive,send)
            if not message.get("more_body",False):
                break
        staged = True

        async def replay():
            nonlocal staged
            if staged:
                staged = False
                return {"type":"http.request","body":bytes(chunks),"more_body":False}
            return await receive()

        await self.app(scope,replay,send)

