from __future__ import annotations

from ultron import ultron_voice


def test_turkish_language_selects_turkish_neural_voice() -> None:
    assert ultron_voice._select_voice("Merhaba", None, "tr-TR") == "tr-TR-AhmetNeural"


def test_hindi_script_keeps_hindi_voice() -> None:
    assert ultron_voice._select_voice("नमस्ते", None, "tr-TR") == ultron_voice.HINDI_VOICE


def test_other_languages_keep_existing_voice_selection() -> None:
    assert ultron_voice._select_voice("Hello", None, "en-GB") == ultron_voice.VOICE
    assert ultron_voice._select_voice("Hello", "custom-voice", None) == "custom-voice"
