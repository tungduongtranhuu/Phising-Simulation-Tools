from phishguard.config import scoring, email_weights

scoring.cache_clear()
scoring()
scoring()
print(scoring.cache_info())

data = scoring()
print("data:", data)
#assert data, "scoring.yaml is empty or unreadable."
print("email_weights():", email_weights())