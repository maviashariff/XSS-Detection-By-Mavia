from sklearn.feature_extraction.text import CountVectorizer
from sklearn.naive_bayes import MultinomialNB

# Small demo dataset
training_data = [
    "hello world",
    "nice comment",
    "welcome user",
    "how are you",
    "<script>alert(1)</script>",
    "javascript:alert(1)",
    "<img src=x onerror=alert(1)>",
    "%3Cscript%3Ealert(1)%3C/script%3E"
]

labels = [
    0, 0, 0, 0,   # Safe
    1, 1, 1, 1    # Malicious
]

vectorizer = CountVectorizer()
X = vectorizer.fit_transform(training_data)

model = MultinomialNB()
model.fit(X, labels)

def ml_detect(user_input):
    X_test = vectorizer.transform([user_input])
    prediction = model.predict(X_test)
    return prediction[0] == 1