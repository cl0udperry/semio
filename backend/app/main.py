import time

import gradio as gr
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse

from app.dashboard import create_dashboard
from app.database import init_db
from app.routes.agentic import router as agentic_router
from app.routes.auth import router as auth_router
from app.routes.projects import router as projects_router
from app.routes.review import router as review_router
from app.routes.scan import router as scan_router

app = FastAPI(title="Semio API", version="1.0.0")

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:7860", "http://localhost:7860"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Add rate limiting middleware
@app.middleware("http")
async def rate_limit_middleware_wrapper(request: Request, call_next):
    # Check UI-only access for public endpoint
    if request.url.path == "/api/review-public":
        from app.middleware.rate_limiter import rate_limiter
        from fastapi.responses import JSONResponse
        from fastapi import status

        # Check if request is coming from UI
        is_ui_request = rate_limiter.is_ui_request(request)

        if not is_ui_request:
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={
                    "error": "Direct API access not allowed",
                    "message": "This endpoint can only be accessed through the Semio dashboard"
                }
            )

        # Check rate limit for UI requests
        rate_limit_ok = rate_limiter.check_rate_limit(request, is_authenticated=False)

        if not rate_limit_ok:
            remaining_time = rate_limiter.get_reset_time(request, is_authenticated=False) - time.time()
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={
                    "error": "Rate limit exceeded",
                    "message": f"Too many requests. Try again in {int(remaining_time)} seconds"
                }
            )

    # For all other requests, proceed normally
    response = await call_next(request)
    return response

# Include routers
app.include_router(auth_router, prefix="/auth", tags=["Authentication"])
app.include_router(scan_router, prefix="/api", tags=["API"])
app.include_router(review_router, prefix="/api", tags=["API"])
app.include_router(projects_router, prefix="/api", tags=["Projects"])

# Import and include agentic AI router
app.include_router(agentic_router, prefix="/api", tags=["Agentic AI"])

@app.on_event("startup")
async def startup_event():
    """Initialize database on startup."""
    init_db()


@app.get("/")
async def root():
    """Redirect root to dashboard."""
    return RedirectResponse(url="/dashboard", status_code=302)

@app.get("/health")
async def health_check():
    return {"status": "healthy"}

# Create the Gradio interface
dashboard = create_dashboard()

# Mount the Gradio app using the correct method
app = gr.mount_gradio_app(app, dashboard, path="/dashboard")
