"""Tests for the LM Studio engine backend."""

from __future__ import annotations

import httpx
import pytest
import respx

from ultron.core.registry import EngineRegistry
from ultron.core.types import Message, Role
from ultron.engine._base import EngineConnectionError
from ultron.engine.openai_compat_engines import LMStudioEngine


@pytest.fixture()
def engine() -> LMStudioEngine:
    EngineRegistry.register_value("lmstudio", LMStudioEngine)
    return LMStudioEngine(host="http://testhost:1234")


class TestLMStudioEngineBasics:
    def test_engine_id(self) -> None:
        assert LMStudioEngine.engine_id == "lmstudio"

    def test_default_host(self) -> None:
        assert LMStudioEngine._default_host == "http://localhost:1234"

    def test_registry_registration(self) -> None:
        EngineRegistry.register_value("lmstudio", LMStudioEngine)
        assert EngineRegistry.get("lmstudio") is LMStudioEngine


class TestLMStudioGenerate:
    def test_generate_returns_content(self, engine: LMStudioEngine) -> None:
        with respx.mock:
            respx.post("http://testhost:1234/v1/chat/completions").mock(
                return_value=httpx.Response(
                    200,
                    json={
                        "choices": [
                            {
                                "message": {"content": "Hello!"},
                                "finish_reason": "stop",
                            }
                        ],
                        "usage": {
                            "prompt_tokens": 5,
                            "completion_tokens": 2,
                            "total_tokens": 7,
                        },
                        "model": "llama-3.1-8b",
                    },
                )
            )
            result = engine.generate(
                [Message(role=Role.USER, content="Hi")], model="llama-3.1-8b"
            )
        assert result["content"] == "Hello!"
        assert result["usage"]["total_tokens"] == 7

    def test_generate_connection_error(self, engine: LMStudioEngine) -> None:
        with respx.mock:
            respx.post("http://testhost:1234/v1/chat/completions").mock(
                side_effect=httpx.ConnectError("refused")
            )
            with pytest.raises(EngineConnectionError):
                engine.generate(
                    [Message(role=Role.USER, content="Hi")], model="llama-3.1-8b"
                )

    @pytest.mark.parametrize("status", [401, 403, 404])
    def test_generate_reports_http_status_for_groq_compat_endpoint(
        self, status: int
    ) -> None:
        engine = LMStudioEngine(
            host="https://api.groq.com/openai", api_key="sk-test-secret"
        )
        with respx.mock:
            route = respx.post("https://api.groq.com/openai/v1/chat/completions").mock(
                return_value=httpx.Response(status, text="provider error")
            )
            with pytest.raises(EngineConnectionError) as exc_info:
                engine.generate(
                    [Message(role=Role.USER, content="Hi")], model="llama-3.1-8b"
                )
        assert (
            route.calls.last.request.headers["Authorization"] == "Bearer sk-test-secret"
        )
        assert f"HTTP {status}" in str(exc_info.value)
        assert "/v1/chat/completions" in str(exc_info.value)
        assert "sk-test-secret" not in str(exc_info.value)

    def test_generate_reports_timeout(self) -> None:
        engine = LMStudioEngine(host="https://api.groq.com/openai")
        with respx.mock:
            respx.post("https://api.groq.com/openai/v1/chat/completions").mock(
                side_effect=httpx.ReadTimeout("timed out")
            )
            with pytest.raises(EngineConnectionError, match="timed out"):
                engine.generate(
                    [Message(role=Role.USER, content="Hi")], model="llama-3.1-8b"
                )


class TestLMStudioHealth:
    def test_health_true(self, engine: LMStudioEngine) -> None:
        with respx.mock:
            respx.get("http://testhost:1234/v1/models").mock(
                return_value=httpx.Response(200, json={"data": []})
            )
            assert engine.health() is True

    def test_health_false(self, engine: LMStudioEngine) -> None:
        with respx.mock:
            respx.get("http://testhost:1234/v1/models").mock(
                side_effect=httpx.ConnectError("refused")
            )
            assert engine.health() is False

    def test_health_logs_http_status(self, caplog: pytest.LogCaptureFixture) -> None:
        engine = LMStudioEngine(
            host="https://api.groq.com/openai", api_key="sk-test-secret"
        )
        with respx.mock:
            route = respx.get("https://api.groq.com/openai/v1/models").mock(
                return_value=httpx.Response(401, text="invalid key")
            )
            assert engine.health() is False
        assert (
            route.calls.last.request.headers["Authorization"] == "Bearer sk-test-secret"
        )
        assert "HTTP 401" in caplog.text
        assert "sk-test-secret" not in caplog.text


class TestLMStudioListModels:
    def test_list_models(self, engine: LMStudioEngine) -> None:
        with respx.mock:
            respx.get("http://testhost:1234/v1/models").mock(
                return_value=httpx.Response(
                    200,
                    json={"data": [{"id": "llama-3.1-8b"}, {"id": "phi-3-mini"}]},
                )
            )
            assert engine.list_models() == ["llama-3.1-8b", "phi-3-mini"]

    def test_list_models_sends_bearer_header(self) -> None:
        engine = LMStudioEngine(host="http://testhost:1234", api_key="sk-test-secret")
        with respx.mock:
            route = respx.get("http://testhost:1234/v1/models").mock(
                return_value=httpx.Response(200, json={"data": []})
            )
            assert engine.list_models() == []
        assert (
            route.calls.last.request.headers["Authorization"] == "Bearer sk-test-secret"
        )

    @pytest.mark.parametrize("status", [401, 403, 404])
    def test_list_models_reports_http_status(self, status: int) -> None:
        engine = LMStudioEngine(host="https://api.groq.com/openai")
        with respx.mock:
            respx.get("https://api.groq.com/openai/v1/models").mock(
                return_value=httpx.Response(status, text="provider error")
            )
            with pytest.raises(EngineConnectionError) as exc_info:
                engine.list_models()
        assert f"HTTP {status}" in str(exc_info.value)
        assert "/v1/models" in str(exc_info.value)

    def test_list_models_reports_timeout(self) -> None:
        engine = LMStudioEngine(host="https://api.groq.com/openai")
        with respx.mock:
            respx.get("https://api.groq.com/openai/v1/models").mock(
                side_effect=httpx.ReadTimeout("timed out")
            )
            with pytest.raises(EngineConnectionError, match="timed out"):
                engine.list_models()

    def test_api_key_env_fallback(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("LMSTUDIO_API_KEY", "sk-lmstudio-env")
        engine = LMStudioEngine(host="http://testhost:1234")
        with respx.mock:
            route = respx.get("http://testhost:1234/v1/models").mock(
                return_value=httpx.Response(200, json={"data": []})
            )
            assert engine.health() is True
        assert (
            route.calls.last.request.headers["Authorization"]
            == "Bearer sk-lmstudio-env"
        )


@pytest.mark.asyncio
async def test_stream_reports_groq_http_status_and_endpoint() -> None:
    engine = LMStudioEngine(host="https://api.groq.com/openai")
    engine._async_transport = httpx.MockTransport(
        lambda request: httpx.Response(403, text="access denied")
    )
    with pytest.raises(
        EngineConnectionError,
        match=r"HTTP 403 for /v1/chat/completions",
    ):
        async for _ in engine.stream(
            [Message(role=Role.USER, content="Hi")], model="llama-3.1-8b"
        ):
            pass
