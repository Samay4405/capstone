"""Provider-agnostic LLM interface. The system runs end-to-end WITHOUT any key (OfflineClient -> rule-based agents).

Select with env AV_LLM = groq | openai | openrouter | ollama | anthropic | gemini | offline   (default: offline)
Override the model with AV_MODEL.   Free options: groq (console.groq.com), ollama (local), gemini free tier.
"""
from __future__ import annotations
import os
from typing import Protocol


class LLMUnavailable(RuntimeError):
    pass


class LLMClient(Protocol):
    name: str
    def complete(self, system: str, prompt: str, max_tokens: int = 700, temperature: float = 0.2) -> str: ...


class OfflineClient:
    name = "offline"

    def complete(self, system, prompt, max_tokens=700, temperature=0.2):
        raise LLMUnavailable("offline mode")


class OpenAICompatClient:
    """Groq, OpenAI, OpenRouter and Ollama all speak the OpenAI chat-completions protocol."""
    PRESETS = {
        "groq": ("https://api.groq.com/openai/v1", "GROQ_API_KEY", "openai/gpt-oss-120b"),
        "openai": (None, "OPENAI_API_KEY", "gpt-4o-mini"),
        "openrouter": ("https://openrouter.ai/api/v1", "OPENROUTER_API_KEY", "meta-llama/llama-3.3-70b-instruct:free"),
        "ollama": ("http://localhost:11434/v1", None, "llama3.1"),
    }

    def __init__(self, preset: str, model: str | None = None):
        base, keyenv, default = self.PRESETS[preset]
        self.name, self.model = preset, model or default
        key = os.environ.get(keyenv) if keyenv else "ollama"
        if not key:
            raise LLMUnavailable(f"{keyenv} not set")
        from openai import OpenAI
        self._c = OpenAI(api_key=key, base_url=base)

    def complete(self, system, prompt, max_tokens=700, temperature=0.2):
        msgs = [{"role": "system", "content": system}, {"role": "user", "content": prompt}]
        kw = dict(model=self.model, messages=msgs, temperature=temperature, max_tokens=max_tokens)
        if self.name == "groq":
            kw["max_tokens"] = max(max_tokens, 1500)            # gpt-oss spends tokens on reasoning
            try:
                return self._c.chat.completions.create(**kw, extra_body={"reasoning_effort": "low"}).choices[0].message.content
            except Exception:
                pass
        return self._c.chat.completions.create(**kw).choices[0].message.content


class AnthropicClient:
    name = "anthropic"

    def __init__(self, model=None):
        if not os.environ.get("ANTHROPIC_API_KEY"):
            raise LLMUnavailable("ANTHROPIC_API_KEY not set")
        import anthropic
        self._c, self.model = anthropic.Anthropic(), model or "claude-sonnet-5-5"

    def complete(self, system, prompt, max_tokens=700, temperature=0.2):
        r = self._c.messages.create(model=self.model, system=system, max_tokens=max_tokens, temperature=temperature,
                                    messages=[{"role": "user", "content": prompt}])
        return r.content[0].text


class GeminiClient:
    name = "gemini"

    def __init__(self, model=None):
        if not os.environ.get("GEMINI_API_KEY"):
            raise LLMUnavailable("GEMINI_API_KEY not set")
        from google import genai
        self._c, self.model = genai.Client(api_key=os.environ["GEMINI_API_KEY"]), model or "gemini-2.0-flash"

    def complete(self, system, prompt, max_tokens=700, temperature=0.2):
        return self._c.models.generate_content(model=self.model, contents=f"{system}\n\n{prompt}").text


def make_client(name: str | None = None) -> LLMClient:
    name = (name or os.environ.get("AV_LLM") or "offline").lower()
    model = os.environ.get("AV_MODEL")
    try:
        if name == "offline":
            return OfflineClient()
        if name in OpenAICompatClient.PRESETS:
            return OpenAICompatClient(name, model)
        if name == "anthropic":
            return AnthropicClient(model)
        if name == "gemini":
            return GeminiClient(model)
    except LLMUnavailable as e:
        print(f"[av.llm] {name} unavailable ({e}); falling back to offline rule-based agents")
    return OfflineClient()
