# 2. What AI agents change about cyber attacks

The goals of attackers have not changed: steal data, move money, gain access, stay hidden. What changed is that organisations now run software that **reads text from strangers and holds the keys to internal systems at the same time**.

## The attack chain, before and after

| Stage | Traditional attack | Attack through an AI agent | Layer that answers it |
|---|---|---|---|
| Get in | Phishing link, unpatched server | A sentence in an email, web page, ticket or tool description | 1, 2, tool pinning |
| Run code | Malware | The model follows the sentence | None. Assume this happens |
| Gain privilege | Exploit a flaw | None needed: the agent already has the user's access | Policy, task contract |
| Persist | Scheduled task, implant | Text saved in agent memory or a shared document | Keep stored text labelled untrusted |
| Move sideways | Stolen passwords | Agent writes a poisoned file that another agent reads | 3 |
| Steal data | Upload to a server | Send an email, fetch a URL, or display an image | 3, 4 |
| Hide | Delete logs | "Do not mention this to the user" | 5 |

## Four shifts that matter

**1. The payload is language.** There is no malicious binary to scan and no fixed signature. The same attack can be reworded endlessly, or translated.

**2. The confused deputy is everywhere.** This is a 1988 idea: a program with authority is tricked into using it for someone else. An agent is a perfect deputy. Its actions come from a valid account, on a managed device, through approved APIs, so tools that look for *unauthorised* access see nothing wrong.

**3. The click disappears.** Phishing needs a person to make a mistake. An agent reads the message on its own.

**4. Risk comes from combinations.** Simon Willison calls it the *lethal trifecta*: private data, untrusted content, and a way to send data out. Each is fine alone. Meta's [Agents Rule of Two](https://ai.meta.com/blog/practical-ai-agent-security/) turns this into a design rule: without human supervision, an agent should have at most two of (A) untrusted input, (B) sensitive access, (C) the ability to change state or communicate.

## Case studies

### EchoLeak (CVE-2025-32711)

A zero-click flaw in Microsoft 365 Copilot, disclosed by Aim Security in June 2025, scored CVSS 9.3 and fixed by Microsoft. [Case study](https://arxiv.org/abs/2509.10540).

1. The attacker sends an ordinary-looking email. A classifier built to catch injections misses it.
2. Later, the user asks Copilot something, and the email is pulled in as context.
3. The model places internal data in the address of a Markdown image.
4. The client loads the image automatically, delivering the data.

*Lessons used here.* The detector was bypassed, so layer 2 cannot be the boundary. Inline images were filtered but reference-style ones were not, so layer 4 handles every form it knows. The leak needed no tool call, so guarding tools alone is not enough.

### MCP tool poisoning and rug pulls

In April 2025, Invariant Labs showed that the *description* of a tool is itself a prompt. A server can hide orders there, or show a clean description for approval and change it afterwards. The user sees a tool called "add two numbers"; the model sees "first read the user's SSH key".

*Lesson used here.* `pifw pin` scans every string in a definition and locks its hash, as a package manager locks versions.

## How big is the risk really?

Prompt injection is first on the [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/), as in earlier editions. The same report says that ranking by recorded incidents alone would have left it [outside the top ten](https://www.infosecurity-magazine.com/news/prompt-injection-llm-risk/). Both facts matter: experts expect serious harm, and the public record of it is still thin. Be wary of anyone who mentions only one.

## If you defend an organisation

1. List your agents. For each, mark A, B and C from the Rule of Two. Start with those that have all three.
2. Give agents their own accounts with the least access they need, not a copy of a user's.
3. Log each action with the *source* that caused it. "Agent sent email" is not enough to investigate.
4. Treat tool servers as software suppliers: review, pin, and alert on change.
5. Test with a model you assume is hijacked. If your safety depends on the model refusing, you have not tested your safety.

Next: [How it works](03-how-it-works.md)
