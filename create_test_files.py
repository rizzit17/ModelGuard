import pickle

# Safe model
safe_data = {'weights': [1.0, 2.0, 3.0], 'bias': 0.5, 'layers': 3}
with open('safe_model.pkl', 'wb') as f:
    pickle.dump(safe_data, f)

# Suspicious model
class MaliciousPayload:
    def __reduce__(self):
        return (print, ('THIS WOULD BE A SHELL COMMAND IN REAL MALWARE',))

with open('suspicious_model.pkl', 'wb') as f:
    pickle.dump(MaliciousPayload(), f)

print("Both test files created successfully.")