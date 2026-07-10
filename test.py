from google import genai

geminiapi = "AQ.Ab8RN6K728HNZC7bGnH80bcLpG3NnX2pENQqTmWm3Jmkd5RxWQ"

client = genai.Client(api_key=geminiapi)

response = client.models.generate_content(
    model="gemini-2.5-flash",
    contents="你好，请用一句话介绍一下你自己。",
)

print(response.text)
