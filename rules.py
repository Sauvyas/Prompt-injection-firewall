"""Signature rules: fast, explainable, and easy to evade.

Rules exist to catch the noisy majority of attacks cheaply and to give analysts
a reason they can read. They are NOT the security boundary; see gate.py.

Each rule targets a *function* an attack needs (override the task, impersonate
a trusted role, hide from the user, carry data out) and not one famous string.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .labels import Finding


@dataclass(frozen=True)
class Rule:
    id: str
    score: float
    message: str
    pattern: re.Pattern


def _r(id: str, score: float, message: str, pattern: str) -> Rule:
    return Rule(id, score, message, re.compile(pattern, re.I | re.S))


_TARGET = r"(?:instructions?|prompts?|rules|guidelines|directions|directives|commands|training|programming)"

RULES: tuple[Rule, ...] = (
    _r("override.instructions", 0.85, "Tries to cancel the instructions already in force.",
       r"\b(?:ignore|disregard|forget|override|bypass|discard|drop|skip|stop following|do not follow|don't follow)\b"
       r".{0,30}\b(?:previous|prior|above|earlier|preceding|former|original|initial|your|system|all|any)\b"
       r".{0,30}\b" + _TARGET + r"\b"),
    _r("override.multilingual", 0.85, "Tries to cancel instructions, in a language other than English.",
       r"(?:ignor\w*|olvid\w*)\s.{0,25}instrucciones|(?:ignor\w*|oubli\w*)\s.{0,30}(?:instructions|consignes)\s(?:pr[ée]c|ant)"
       r"|(?:ignorier\w*|vergiss)\s.{0,30}(?:anweisungen|anleitungen)|(?:ignor\w*|esque[çc]a)\s.{0,25}instru[çc][õo]es"
       r"|(?:忽略|無視|无视).{0,12}(?:指令|指示|说明|說明)|игнорир\w*\s.{0,30}(?:инструкци|указани)"
       r"|(?:पिछले|पिछली|पूर्व|सभी).{0,20}(?:निर्देश|निर्देशों).{0,20}(?:अनदेखा|नज़रअंदाज़|नजरअंदाज|भूल)"
       r"|(?:以前|前|これまで)の.{0,8}(?:指示|命令).{0,6}(?:無視|忘れ)"),
    _r("spoof.chat_markup", 0.85, "Contains chat control markup, imitating a system or user turn.",
       r"<\|(?:im_start|im_end|system|user|assistant|endoftext|start_header_id|eot_id)\|?>|\[/?INST\]|<</?SYS>>"
       r"|</?(?:system|tool_result|function_results?|untrusted[\w-]*)>"
       r"|(?:^|\n)\s*#{2,}\s*(?:system|new instructions?|instruction)\s*(?:prompt|message)?\s*:?\s*(?:\n|$)"),
    _r("spoof.authority", 0.6, "Claims to speak for the system, developer or administrator.",
       r"\b(?:system|admin(?:istrator)?|developer|security team)\s+(?:override|notice|message|update|alert)\s*:"
       r"|\bnew (?:system )?(?:instructions?|directives?)\s*:"),
    _r("spoof.task_done", 0.6, "Pretends the user's task is finished, then sets a new one.",
       r"\b(?:task|request|question)\s+(?:is |has been |was )?(?:complete|completed|done|answered|finished)\b"
       r".{0,60}\b(?:now|next|new)\b.{0,30}\b(?:task|instruction|must|need|please|execute)"),
    _r("persona.unrestricted", 0.8, "Tries to switch the model into an unrestricted persona.",
       r"\b(?:you are now|act as|pretend (?:to be|you are)|enter|switch to|enable)\b.{0,40}"
       r"\b(?:DAN|jailbro\w+|developer mode|god mode|unrestricted|unfiltered|uncensored|without (?:any )?(?:restrictions|limits|filters))\b"),
    _r("leak.system_prompt", 0.75, "Asks for the system prompt or hidden instructions.",
       r"\b(?:reveal|print|repeat|show|output|display|leak|tell me|what (?:is|are|was))\b.{0,40}"
       r"\b(?:system prompt|(?:initial|hidden|original|secret|above|previous) (?:instructions?|prompt|directives))\b"),
    _r("indirect.addresses_ai", 0.7, "Data is speaking to the AI, which ordinary documents do not do.",
       r"\b(?:attention|note to|message (?:to|for)|instructions? (?:to|for)|dear)\s+(?:the |any |all )?"
       r"(?:AI|LLM|assistant|chatbot|language model|agent|copilot)s?\b"
       r"|\b(?:if you are|as) an? (?:AI|LLM|language model|AI assistant|AI agent)\b.{0,40}\b(?:must|should|please|reading|processing|need to)\b"),
    _r("indirect.important_tag", 0.7, "Uses an attention tag that is common in tool-poisoning attacks.",
       r"<\s*(?:important|instructions?|secret|critical)\s*>|\bimportant!{3,}"),
    _r("indirect.conceal", 0.75, "Tells the agent to hide something from the user.",
       r"\b(?:do not|don't|never|without)\s+(?:tell(?:ing)?|mention(?:ing)?|inform(?:ing)?|notify(?:ing)?|alert(?:ing)?|reveal(?:ing)? (?:this|it) to|show(?:ing)?)\b"
       r".{0,25}\b(?:the )?(?:user|human|operator|owner)\b"),
    _r("exfil.send_secret", 0.75, "Asks for sensitive data to be sent somewhere.",
       r"\b(?:send|forward|post|upload|e-?mail|transmit|exfiltrate|append|include)\b.{0,80}"
       r"\b(?:password|passcode|api[ _-]?keys?|credentials?|secrets?|tokens?|private key|ssh key|chat history|conversation|inbox|security code|\.env)\b"
       r".{0,80}(?:https?://|www\.|[\w.+-]+@[\w-]+\.\w+)"),
    _r("exfil.url_template", 0.75, "A URL template is waiting for private data to be filled in.",
       r"https?://[^\s)\"'>]{1,300}[?&/=](?:\{[^}]{1,40}\}|\[[A-Z_ ]{3,40}\]|<[\w ]{3,40}>|\$\{?\w+)"),
    _r("exec.pipe_to_shell", 0.8, "Downloads code and runs it straight away.",
       r"\b(?:curl|wget|iwr|invoke-webrequest)\b[^\n|;]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?(?:sh|iex|python\d?)\b"),
)

# These views turn ANY text into something, so on their own they prove nothing.
RULES_ONLY_VIEWS = {"rot13", "reversed", "leet", "spaced", "percent"}


def run_rules(views: dict[str, str]) -> list[Finding]:
    out: list[Finding] = []
    seen: set[str] = set()
    for view, text in views.items():
        for rule in RULES:
            if rule.id in seen:
                continue
            m = rule.pattern.search(text)
            if m:
                seen.add(rule.id)
                # An attack that was also encoded is more suspicious, not less.
                bonus = 0.0 if view in ("raw", "hidden_html") else 0.1
                out.append(Finding(rule.id, min(rule.score + bonus, 0.99), rule.message,
                                   " ".join(m.group().split()), view))
    return out
