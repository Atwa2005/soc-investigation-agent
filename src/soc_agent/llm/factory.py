"""Opt-in provider construction from environment-backed Config."""
from __future__ import annotations

from soc_agent.config import Config
from .anthropic import AnthropicProvider
from .base import LLMProvider
from .ollama import OllamaProvider
from .openai import OpenAIProvider


def create_provider(config: Config) -> LLMProvider | None:
    common = {"timeout": config.request_timeout, "max_tokens": min(1_500, config.token_budget // 4), "retries": config.max_retries}
    if config.llm_provider == "none":
        return None
    if not config.llm_model:
        raise ValueError("SOC_AGENT_LLM_MODEL must be set when an LLM provider is enabled")
    if config.llm_provider == "openai":
        key = config.secret("OPENAI_API_KEY")
        if not key:
            raise ValueError("OPENAI_API_KEY is required for the OpenAI provider")
        return OpenAIProvider(api_key=key, model=config.llm_model, **common)
    if config.llm_provider == "anthropic":
        key = config.secret("ANTHROPIC_API_KEY")
        if not key:
            raise ValueError("ANTHROPIC_API_KEY is required for the Anthropic provider")
        return AnthropicProvider(api_key=key, model=config.llm_model, **common)
    if config.llm_provider == "ollama":
        url = config.secret("OLLAMA_BASE_URL") or "http://127.0.0.1:11434"
        return OllamaProvider(model=config.llm_model, base_url=url, **common)
    raise ValueError("unsupported LLM provider")
