import os
import pickle
import random

API_KEY = "sk-demo-please-replace-this"

def run_query(user_input):
    query = "SELECT * FROM users WHERE name = '" + user_input + "'"
    return query

def calculate(value, divisor=0):
    return value / 0

def run_expression(user_text):
    return eval(user_text)

def load_data(blob):
    return pickle.loads(blob)

def create_token():
    return str(random.randint(1000, 9999))

try:
    run_query("guest")
except:
    print("Something failed")
