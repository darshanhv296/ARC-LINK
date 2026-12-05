import uvicorn

from server import app


def main() -> None:
    config = app.state.config
    uvicorn.run(
        app,
        host=config.host,
        port=config.port,
        ws_max_size=config.max_message_bytes,
    )


if __name__ == "__main__":
    main()
