"""LLM ペイロード生成のリトライとフォールバックを検証する。"""
import asyncio
import json
import os
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

from wscan.payload_encoder import expand_payloads
from wscan.payload_gen import PayloadGenerator, baseline_status_requires_resume


class _Response:
    def __init__(self, status_code, data=None):
        self.status_code = status_code
        self._data = data or {}

    def json(self):
        return self._data


def _mock_async_client(responses):
    client = MagicMock()
    client.post = AsyncMock(side_effect=responses)
    context = MagicMock()
    context.__aenter__ = AsyncMock(return_value=client)
    context.__aexit__ = AsyncMock(return_value=None)
    return client, context


class PayloadGenerationRetryTests(unittest.TestCase):
    def _generator(self):
        return PayloadGenerator(
            provider="openai",
            openai_model="gpt-test",
            llm_send_policy="external_explicit",
            allow_external_llm=True,
            default_payloads={"xss": ["default-payload"]},
            prompt_templates={"xss": "Generate for {field_name} at {url}"},
            llm_timeout_seconds=1.25,
            llm_max_retries=1,
        )

    def test_429_retries_and_uses_generated_payloads(self):
        generated = "<svg/onload=alert(1)>"
        client, context = _mock_async_client([
            _Response(429),
            _Response(200, {
                "choices": [{"message": {"content": json.dumps([generated])}}]
            }),
        ])

        with patch.dict(os.environ, {"OPENAI_API_KEY": "test-key"}, clear=False):
            generator = self._generator()
        with patch("wscan.llm_client.httpx.AsyncClient", return_value=context) as factory, \
             patch("wscan.llm_client.asyncio.sleep", new_callable=AsyncMock) as sleep:
            payloads = asyncio.run(generator.generate(
                "xss", "query", "https://target.test/"
            ))

        self.assertIn(generated, payloads)
        self.assertEqual(client.post.await_count, 2)
        self.assertEqual(factory.call_count, 2)
        factory.assert_called_with(timeout=1.25)
        sleep.assert_awaited_once_with(0.5)

    def test_400_falls_back_to_default_without_retry(self):
        client, context = _mock_async_client([_Response(400)])

        with patch.dict(os.environ, {"OPENAI_API_KEY": "test-key"}, clear=False):
            generator = self._generator()
        with patch("wscan.llm_client.httpx.AsyncClient", return_value=context), \
             patch("wscan.llm_client.asyncio.sleep", new_callable=AsyncMock) as sleep:
            payloads = asyncio.run(generator.generate(
                "xss", "query", "https://target.test/"
            ))

        expected = expand_payloads(
            ["default-payload"],
            "xss",
            max_variants_per_payload=1,
            max_total=40,
        )
        self.assertEqual(payloads, expected)
        self.assertEqual(client.post.await_count, 1)
        sleep.assert_not_awaited()

    def test_learning_summary_provider_is_invoked_and_included_in_prompt(self):
        summary = (
            "LEARNED payloads that produced findings on prior scans\n"
            "- `<svg onload=x>` -> 2/2 succeeded"
        )
        calls = []

        def _provider():
            calls.append(1)
            return summary

        with patch.dict(os.environ, {"OPENAI_API_KEY": "test-key"}, clear=False):
            generator = self._generator()
        with patch.object(
            generator, "_check_llm_available", new=AsyncMock(return_value=True)
        ), patch.object(
            generator, "_call_llm", new=AsyncMock(return_value=(["generated"], "ok"))
        ) as call_llm:
            asyncio.run(generator.generate(
                "xss",
                "query",
                "https://target.test/",
                learning_summary_provider=_provider,
            ))

        # LLM 生成パスに入ったので provider は 1 度だけ呼ばれ、要約が prompt に載る。
        self.assertEqual(len(calls), 1)
        prompt = call_llm.await_args.args[0]
        self.assertIn(summary, prompt)

    def test_learning_summary_provider_not_invoked_when_custom_payloads(self):
        """custom payloads 指定時は generate が即 return し、provider は呼ばれない（遅延の要）。"""
        calls = []

        def _provider():
            calls.append(1)
            return "should-not-appear"

        with patch.dict(os.environ, {"OPENAI_API_KEY": "test-key"}, clear=False):
            generator = self._generator()
        payloads = asyncio.run(generator.generate(
            "xss",
            "query",
            "https://target.test/",
            custom_payloads=["only-this"],
            learning_summary_provider=_provider,
        ))

        self.assertEqual(payloads, ["only-this"])
        self.assertEqual(calls, [])

    def test_call_llm_preserves_all_completion_statuses(self):
        for status in ("transient", "empty", "unavailable", "permanent", "blocked"):
            with self.subTest(status=status):
                with patch.object(
                    __import__("wscan.payload_gen", fromlist=["complete_text"]),
                    "complete_text", new=AsyncMock(return_value=(None, status)),
                ):
                    result = asyncio.run(self._generator()._call_llm("prompt", return_status=True))
                self.assertEqual(result, (None, status))

    def test_only_transient_and_empty_status_require_resume(self):
        for status in ("transient", "empty", "unavailable", "permanent", "blocked"):
            with self.subTest(status=status):
                self.assertEqual(
                    baseline_status_requires_resume(status),
                    status in {"transient", "empty"},
                )

    def test_generation_keeps_fallback_payloads_and_reports_status(self):
        for status in ("transient", "empty", "unavailable", "permanent", "blocked"):
            with self.subTest(status=status):
                generator = self._generator()
                with patch.object(
                    generator, "_check_llm_available", new=AsyncMock(return_value=True)
                ), patch.object(
                    generator, "_call_llm", new=AsyncMock(return_value=(None, status))
                ):
                    payloads, observed_status = asyncio.run(generator.generate(
                        "xss", "query", "https://target.test/", return_status=True
                    ))
                self.assertTrue(payloads)  # fallback scan still runs immediately
                self.assertEqual(observed_status, status)


if __name__ == "__main__":
    unittest.main()
