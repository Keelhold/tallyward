"""Demo app code (never executed by Tallyward): customer support assistant."""
from openai import OpenAI

client = OpenAI()


def answer(question: str) -> str:
    resp = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": question}],
    )
    return resp.choices[0].message.content
