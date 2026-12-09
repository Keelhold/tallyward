"""Demo app code (never executed by Tallyward): a summarizer someone added without registering it."""
import anthropic

client = anthropic.Anthropic()


def summarize(text: str) -> str:
    msg = client.messages.create(
        model="claude-sonnet-4-5",
        max_tokens=300,
        messages=[{"role": "user", "content": f"Summarize this ticket:\n{text}"}],
    )
    return msg.content[0].text
