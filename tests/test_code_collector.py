# SPDX-License-Identifier: PolyForm-Small-Business-1.0.0
# Copyright (c) 2026 Saivignesh-1177 (Keelhold)
import json
import unittest

from tallyward.collectors import code
from tallyward.model import Inventory

from helpers import tmpdir, write


def scan(root):
    inv = Inventory()
    code.collect(root, inv)
    return inv


class CodeCollectorTest(unittest.TestCase):
    def setUp(self):
        self.root = tmpdir(self)

    def test_python_imports_and_bedrock_client(self):
        write(self.root, "app/a.py", "import os\nfrom openai import OpenAI\nm = 'gpt-4o-mini'\n")
        write(self.root, "app/b.py", "import google.genai as genai\nfrom langchain_openai import ChatOpenAI\n")
        write(self.root, "app/c.py", "import boto3\nc = boto3.client('bedrock-runtime')\nid='anthropic.claude-3-haiku-20240307-v1:0'\n")
        write(self.root, "app/d.py", "from azure.ai.inference import ChatCompletionsClient\nimport transformers\n")
        inv = scan(self.root)
        a = inv.assets
        self.assertIn("model_api_use:openai", a)
        self.assertEqual(a["model_api_use:openai"].evidence[0].line, 2)
        self.assertIn("gpt-4o-mini", a["model_api_use:openai"].details["model_ids"])
        self.assertIn("model_api_use:google", a)
        self.assertIn("model_api_use:langchain", a)
        self.assertIn("model_api_use:azure", a)
        self.assertIn("model_api_use:huggingface", a)
        bed = a["model_api_use:aws-bedrock"]
        self.assertEqual(bed.evidence[0].line, 2)
        self.assertIn("anthropic.claude-3-haiku-20240307-v1:0", bed.details["model_ids"])

    def test_js_imports(self):
        write(self.root, "web/x.ts", "import Anthropic from '@anthropic-ai/sdk'\nconst b = require(\"@aws-sdk/client-bedrock-runtime\")\nimport { x } from '@langchain/openai'\nimport fs from 'fs'\n")
        a = scan(self.root).assets
        self.assertIn("model_api_use:anthropic", a)
        self.assertIn("model_api_use:aws-bedrock", a)
        self.assertIn("model_api_use:langchain", a)
        self.assertEqual(len([k for k in a if k.startswith("model_api_use")]), 3)

    def test_python_manifests_and_locks(self):
        write(self.root, "requirements.txt", "# deps\nopenai==1.54.4\nanthropic>=0.39\nrequests==2.0\nllama-index-core==0.11.0\n")
        write(self.root, "pyproject.toml", '[project]\nname="x"\ndependencies = [\n  "google-genai==1.2.0",\n  "flask",\n]\n'
              '[tool.poetry.dependencies]\npython = "^3.10"\nmistralai = "^1.0"\n')
        write(self.root, "uv.lock", '[[package]]\nname = "transformers"\nversion = "4.46.0"\n\n[[package]]\nname = "numpy"\nversion = "2.0.0"\n')
        write(self.root, "sub/poetry.lock", '[[package]]\nname = "langchain-core"\nversion = "0.3.1"\n')
        a = scan(self.root).assets
        self.assertEqual(a["sdk_dependency:openai"].version, "1.54.4")
        self.assertIsNone(a["sdk_dependency:anthropic"].version)
        self.assertIn("sdk_dependency:llama-index-core", a)
        self.assertEqual(a["sdk_dependency:google-genai"].version, "1.2.0")
        self.assertIn("sdk_dependency:mistralai", a)
        self.assertEqual(a["sdk_dependency:transformers"].version, "4.46.0")
        self.assertEqual(a["sdk_dependency:transformers"].evidence[0].line, 2)
        self.assertEqual(a["sdk_dependency:langchain-core"].version, "0.3.1")
        self.assertNotIn("sdk_dependency:requests", a)
        self.assertNotIn("sdk_dependency:numpy", a)
        self.assertNotIn("sdk_dependency:flask", a)

    def test_node_manifests(self):
        write(self.root, "package.json", json.dumps({"dependencies": {"openai": "4.67.0", "express": "4"},
                                                     "devDependencies": {"@ai-sdk/openai": "^1.0.0"}}, indent=2))
        write(self.root, "package-lock.json", json.dumps({"packages": {"": {}, "node_modules/openai": {"version": "4.67.0"},
                                                                       "node_modules/@anthropic-ai/sdk": {"version": "0.30.1"}}}, indent=2))
        a = scan(self.root).assets
        self.assertEqual(a["sdk_dependency:openai"].version, "4.67.0")
        self.assertEqual(len(a["sdk_dependency:openai"].evidence), 2)
        self.assertEqual(a["sdk_dependency:@anthropic-ai/sdk"].version, "0.30.1")
        self.assertIn("sdk_dependency:@ai-sdk/openai", a)
        self.assertNotIn("sdk_dependency:express", a)

    def test_model_files_and_agent_configs(self):
        write(self.root, "models/m.safetensors", b"\x00\x01", "wb")
        write(self.root, "x/model.gguf", b"GGUF", "wb")
        write(self.root, "checkpoints/w.bin", b"\x00", "wb")
        write(self.root, "data/blob.bin", b"\x00", "wb")
        write(self.root, "weights.pt", b"\x80", "wb")
        write(self.root, "AGENTS.md", "rules")
        write(self.root, ".github/copilot-instructions.md", "rules")
        a = scan(self.root).assets
        self.assertIn("model_file:models/m.safetensors", a)
        self.assertEqual(len(a["model_file:models/m.safetensors"].details["sha256"]), 64)
        self.assertIn("model_file:x/model.gguf", a)
        self.assertIn("model_file:checkpoints/w.bin", a)
        self.assertNotIn("model_file:data/blob.bin", a)
        self.assertIn("pickle", a["model_file:weights.pt"].details["note"])
        self.assertIn("agent_config:AGENTS.md", a)
        self.assertIn("agent_config:.github/copilot-instructions.md", a)

    def test_skips_vendored_dirs(self):
        write(self.root, "node_modules/openai/index.js", "import x from 'openai'\n")
        write(self.root, ".venv/lib/a.py", "import openai\n")
        self.assertEqual(scan(self.root).assets, {})


if __name__ == "__main__":
    unittest.main()
