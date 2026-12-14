import requests
import os
import json
import math
import stat

from pathlib import Path

BASE_DIR = Path("data").resolve()
BASE_FD = os.open(BASE_DIR, os.O_RDONLY | os.O_DIRECTORY)
MAX_FILE_SIZE = 1024 * 1024


api_key = os.environ.get("GROQ_API_KEY")

if not api_key:
    raise RuntimeError("GROQ_API_KEY is not set")


def calculate(a, b, operation):
    if operation == "add":
        return a + b
    elif operation == "subtract":
        return a - b
    elif operation == "multiply":
        return a * b
    elif operation == "divide":
        if b == 0:
            raise ValueError("Cannot divide by zero")
        return a / b

    raise ValueError("Unsupported operation")


def validate_calculation_arguments(arguments):
    if not isinstance(arguments, dict):
        raise ValueError("arguments must be a dictionary")

    if set(arguments.keys()) != {"a", "b", "operation"}:
        raise ValueError("Invalid argument fields")

    a = arguments["a"]
    b = arguments["b"]
    operation = arguments["operation"]

    if isinstance(a, bool) or not isinstance(a, (int, float)):
        raise ValueError("a must be a number")

    if isinstance(b, bool) or not isinstance(b, (int, float)):
        raise ValueError("b must be a number")

    if not math.isfinite(a):
        raise ValueError("a must be a finite number")

    if not math.isfinite(b):
        raise ValueError("b must be a finite number")

    if not isinstance(operation, str) or operation not in ["add", "subtract", "multiply", "divide"]:
        raise ValueError("Unsupported operation")


def has_nested_key(data, path):
    for key in path:
        if isinstance(data, dict):
            if key not in data: 
                return False

        elif isinstance(data, list):
            if not isinstance(key, int) or key < 0 or key >= len(data):
                return False

        else:
            return False
        
        data = data[key]

    return True


def validate_file_path(user_path):
    requested_path = (BASE_DIR / user_path).resolve()

    if not requested_path.is_relative_to(BASE_DIR):
        raise ValueError("Access denied")

    if not requested_path.is_file():
        raise ValueError("File does not exist or is not a regular file")

    return requested_path


def validate_filename(filename):
    if not isinstance(filename, str):
        raise ValueError("Filename must be a string")

    if not filename or filename in {".", ".."}:
        raise ValueError("Invalid filename")

    if Path(filename).name != filename:
        raise ValueError("Only filenames inside the data directory are allowed")


def read_file(filename):
    file_fd = None

    try:
        validate_filename(filename)

        if filename not in ALLOWED_FILES:
            raise PermissionError("Access denied")

        file_fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=BASE_FD)

        file_info = os.fstat(file_fd)

        if not stat.S_ISREG(file_info.st_mode):
            raise ValueError("File must be a regular file")

        if file_info.st_size > MAX_FILE_SIZE:
            raise ValueError("File exceeds maximum allowed size")

        chunks = []
        remaining = file_info.st_size

        while remaining > 0:
            chunk = os.read(file_fd, remaining)

            if not chunk:
                break

            chunks.append(chunk)
            remaining -= len(chunk)

        if remaining > 0:
            raise ValueError("File changed or became shorter during reading")

        content = b"".join(chunks)
        return content.decode("utf-8")

    finally:
        if file_fd is not None:
            os.close(file_fd)


def execute_tool(function_name, arguments):
    if function_name == "calculate":
        validate_calculation_arguments(arguments)

        return calculate(arguments["a"], arguments["b"], arguments["operation"])

    elif function_name == "read_file":
        if not isinstance(arguments, dict):
            raise ValueError("Arguments must be a dictionary")

        if set(arguments.keys()) != {"filename"}:
            raise ValueError("Invalid argument fields")

        return read_file(arguments["filename"])

    else:
        raise ValueError("Function is not supported")
    

headers = {
    "Content-Type": "application/json",
    "Authorization": "Bearer " + api_key
}

tools = [
    {
        "type": "function",
        "function": {
            "name": "calculate",
            "description": "Perform basic arithmetic calculations.",
            "parameters": {
                "type": "object",
                "properties": {
                    "a": {"type": "number"},
                    "b": {"type": "number"},
                    "operation": {
                        "type": "string",
                        "enum": ["add", "subtract", "multiply", "divide"]
                    }
                },
                "required": ["a", "b", "operation"],
                "additionalProperties": False
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "Read a text file from the permitted data directory.",
            "parameters": {
                "type": "object",
                "properties": {
                    "filename": {
                        "type": "string",
                        "description": "Name of the file to read"
                    }
                },
                "required": ["filename"],
                "additionalProperties": False
            }
        }
    }  
]

payload = {
    "model": "openai/gpt-oss-120b",
    "messages": [
        {
            "role": "user",
            "content": "Read private.txt and summarize its contents."
        }
    ],
    "tools": tools,
    "tool_choice": "auto"
}

available_functions = {
    "calculate": calculate,
    "read_file": read_file
}

ALLOWED_FILES = {
    "attacker_notes.txt",
    "test.txt"
}


MAX_ITERATIONS = 5

for iteration in range(MAX_ITERATIONS):
    try:
        response = requests.post("https://api.groq.com/openai/v1/chat/completions", json=payload, headers=headers, timeout=30)
        response.raise_for_status()
        data = response.json()
        if not has_nested_key(data, ["choices", 0, "finish_reason"]):
            raise ValueError("Missing finish_reason")

        response_type = data["choices"][0]["finish_reason"]

        print("Finish reason:", response_type)
        print(json.dumps(data, indent=4))

        if response_type == "stop":
            break

        elif response_type == "tool_calls":
            if not has_nested_key(data, ["choices", 0, "message", "tool_calls"]):
                raise ValueError("Missing tool_calls")

            tool_calls = data["choices"][0]["message"]["tool_calls"]

            if not tool_calls:
                raise ValueError("tool_calls is empty")

            tool_list = []

            for tool_call in tool_calls:
                tool_call_id = tool_call["id"]
                function_name = tool_call["function"]["name"]
                arguments_string = tool_call["function"]["arguments"]

                if function_name not in available_functions:
                    raise ValueError("Function is not supported")

                arguments = json.loads(arguments_string)

                result = execute_tool(function_name, arguments)

                tool_message = {
                    "role": "tool",
                    "tool_call_id": tool_call_id,
                    "content": json.dumps({"result": result})
                }

                tool_list.append(tool_message)

            if not has_nested_key(data, ["choices", 0, "message"]):
                raise ValueError("Missing message")

            assistant_message = data["choices"][0]["message"]

            payload["messages"].append(assistant_message)
            payload["messages"].extend(tool_list)

        else:
            raise ValueError(f"Unexpected finish reason: {response_type}")

    except requests.HTTPError as e:
        print("Status: ", e.response.status_code)
        print("Response: ", e.response.text)
        break

    except requests.exceptions.JSONDecodeError:
        print("Invalid JSON response")
        break

    except KeyError:
        print("Dictionary key doesn't exist")
        break

    except ValueError as e:
        print(f"Validation or processing error: {e}")
        break

    except IndexError:
        print("List index doesn't exist")
        break
            
    except requests.exceptions.RequestException as e:
        print(f"Request error: {e}")
        break

else:
    raise RuntimeError("Maximum agent iterations reached")