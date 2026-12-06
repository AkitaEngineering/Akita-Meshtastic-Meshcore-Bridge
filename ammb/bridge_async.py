# ammb/bridge_async.py
"""
Async entry-point wrapper around the production Bridge.

The production forwarding path is the same thread-based Bridge used by
run_bridge.py. This wrapper adds an in-process FastAPI server so health
and metrics share process state with the running bridge.
"""

import asyncio
import logging
import threading
from concurrent.futures import Future
from typing import Optional

from ammb.bridge import Bridge
from ammb.config_handler import BridgeConfig


class AsyncBridge:
    """Run the production bridge under asyncio, with an optional API."""

    def __init__(self, config: BridgeConfig):
        self.logger = logging.getLogger(__name__)
        self.config = config
        # The async wrapper owns the FastAPI server. Disable the synchronous
        # HTTP server in the wrapped Bridge so both implementations never try
        # to bind the same configured port.
        bridge_config = (
            config._replace(api_enabled=False)
            if config.api_enabled
            else config
        )
        self.bridge = Bridge(bridge_config)
        self._running = False
        self._bridge_thread: Optional[threading.Thread] = None

    async def start(self):
        """Start the production bridge and optional in-process API."""
        try:
            await self._start()
        finally:
            await self.shutdown()

    async def _start(self):
        self._running = True
        api_task: Optional[asyncio.Task] = None
        server = None

        if self.config.api_enabled:
            try:
                import uvicorn

                from ammb.api_async import app, configure_async_api

                configure_async_api(
                    self.bridge,
                    getattr(self.config, "api_token", None),
                )
                server_config = uvicorn.Config(
                    app,
                    host=self.config.api_host or "127.0.0.1",
                    port=int(self.config.api_port or 8080),
                    log_level="info",
                )
                server = uvicorn.Server(server_config)

                async def serve_api():
                    try:
                        await server.serve()
                    except SystemExit as exc:
                        raise RuntimeError("Async API server failed to start") from exc

                api_task = asyncio.create_task(serve_api())
                self.logger.info(
                    "Async API server starting on http://%s:%s",
                    self.config.api_host or "127.0.0.1",
                    self.config.api_port or 8080,
                )
            except Exception as e:
                self.logger.error(
                    "Failed to start async API server: %s", e, exc_info=True
                )
                raise RuntimeError("Failed to start the configured async API") from e

        bridge_result: Future[None] = Future()

        def run_bridge() -> None:
            try:
                self.bridge.run()
            except Exception as exc:
                bridge_result.set_exception(exc)
            else:
                bridge_result.set_result(None)

        self._bridge_thread = threading.Thread(
            target=run_bridge,
            name="AMMB-Bridge",
            daemon=True,
        )
        self._bridge_thread.start()
        self.logger.info("Production bridge thread started.")

        try:
            while self._bridge_thread.is_alive() and self._running:
                if api_task is not None and api_task.done():
                    failure = api_task.exception()
                    if failure is not None:
                        raise RuntimeError(
                            "Async API server stopped unexpectedly"
                        ) from failure
                    raise RuntimeError("Async API server stopped unexpectedly")
                await asyncio.sleep(0.25)
            if bridge_result.done():
                bridge_result.result()
        except asyncio.CancelledError:
            self.logger.info("AsyncBridge received cancellation signal.")
            raise
        except Exception as e:
            self.logger.critical(
                "Unhandled exception in AsyncBridge: %s", e, exc_info=True
            )
            raise
        finally:
            if server is not None:
                server.should_exit = True
            if api_task is not None:
                try:
                    await asyncio.wait_for(api_task, timeout=5)
                except asyncio.TimeoutError:
                    api_task.cancel()
                    try:
                        await api_task
                    except asyncio.CancelledError:
                        pass

    def request_shutdown(self) -> None:
        """Request a graceful stop from a synchronous signal handler."""
        self._running = False
        self.bridge.shutdown_event.set()

    async def shutdown(self):
        self.logger.info("Shutting down AsyncBridge...")
        self._running = False
        await asyncio.to_thread(self.bridge.stop)
        if self._bridge_thread and self._bridge_thread.is_alive():
            await asyncio.to_thread(self._bridge_thread.join, timeout=10)
        self.logger.info("AsyncBridge shutdown complete.")
