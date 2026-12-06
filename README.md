Intrusion-Detection-System
 data_preprocessing.py
 model_training.py
 prediction.py
 urls.py
 index.html
 dashboard.html
 requirements.txt
2. File 1 — data_preproc

import os
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
import time

data_preprocessing.py
# Read dataset column names
cols = """duration,protocol_type,service,flag,src_bytes,dst_bytes,
land,wrong_fragment,urgent,hot,num_failed_logins,logged_in,
num_compromised,root_shell,su_attempted,num_root,
num_file_creations,num_shells,num_access_files,
num_outbound_cmds,is_host_login,is_guest_login,count,
srv_count,serror_rate,srv_serror_rate,rerror_rate,
srv_rerror_rate,same_srv_rate,diff_srv_rate,
srv_diff_host_rate,dst_host_count,dst_host_srv_count,
dst_host_same_srv_rate,dst_host_diff_srv_rate,
dst_host_same_src_port_rate,dst_host_srv_diff_host_rate,
dst_host_serror_rate,dst_host_srv_serror_rate,
dst_host_rerror_rate,dst_host_srv_rerror_rate"""

columns = [c.strip() for c in cols.split(",") if c.strip()]
columns.append("target")

# Attack type mapping
attacks_types = {
    'normal': 'normal',
    'back': 'dos',
    'buffer_overflow': 'u2r',
    'ftp_write': 'r2l',
    'guess_passwd': 'r2l',
    'imap': 'r2l',
    'ipsweep': 'probe',
    'land': 'dos',
    'loadmodule': 'u2r',
    'multihop': 'r2l',
    'neptune': 'dos',
    'nmap': 'probe',
    'perl': 'u2r',
    'phf': 'r2l',
    'pod': 'dos',
    'portsweep': 'probe',
    'rootkit': 'u2r',
    'satan': 'probe',
    'smurf': 'dos',
    'spy': 'r2l',
    'teardrop': 'dos',
    'warezclient': 'r2l',
    'warezmaster': 'r2l'
}

# Dataset loading
# Replace this path with your actual dataset location
path = "kddcup.data_10_percent.gz"

df = pd.read_csv(path, names=columns)

# Add attack type column
df['Attack Type'] = df.target.apply(
    lambda r: attacks_types[r[:-1]]
)

# Data preprocessing
df = df.dropna(axis='columns')

df = df[
    [col for col in df if df[col].nunique() > 1]
]

# Remove highly correlated features
df.drop('num_root', axis=1, inplace=True)
df.drop('srv_serror_rate', axis=1, inplace=True)
df.drop('srv_rerror_rate', axis=1, inplace=True)
df.drop('dst_host_srv_serror_rate', axis=1, inplace=True)
df.drop('dst_host_serror_rate', axis=1, inplace=True)
df.drop('dst_host_rerror_rate', axis=1, inplace=True)
df.drop('dst_host_srv_rerror_rate', axis=1, inplace=True)
df.drop('dst_host_same_srv_rate', axis=1, inplace=True)

# Feature mapping
pmap = {
    'icmp': 0,
    'tcp': 1,
    'udp': 2
}

df['protocol_type'] = df['protocol_type'].map(pmap)

fmap = {
    'SF': 0,
    'S0': 1,
    'REJ': 2,
    'RSTR': 3,
    'RSTO': 4,
    'SH': 5,
    'S1': 6,
    'S2': 7,
    'RSTOS0': 8,
    'S3': 9,
    'OTH': 10
}

df['flag'] = df['flag'].map(fmap)

df.drop('service', axis=1, inplace=True)

model_training.py

import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import MinMaxScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score
import joblib

# Target variable and features
df = df.drop(['target'], axis=1)

Y = df[['Attack Type']]
X = df.drop(['Attack Type'], axis=1)

# Feature scaling
sc = MinMaxScaler()
X = sc.fit_transform(X)

# Split training and testing data
X_train, X_test, Y_train, Y_test = train_test_split(
    X,
    Y,
    test_size=0.33,
    random_state=42
)

# Random Forest classifier
model = RandomForestClassifier(n_estimators=30)

model.fit(X_train, Y_train.values.ravel())

# Model evaluation
print("Train score is:", model.score(X_train, Y_train))
print("Test score is:", model.score(X_test, Y_test))

# Save trained model
joblib.dump(model, "model.h5")

prediction.py

import numpy as np
import joblib

# Load trained Random Forest model
model = joblib.load("model.h5")

# Sample network input from original report
arr = np.array([
    0, 1, 1, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 216, 18,
    1, 0, 0.08, 0.06, 0, 255, 18, 0.07, 0, 0
])

# Predict network activity
rf_pred = model.predict(arr.reshape(1, -1))

print("Detection Result:", rf_pred[0])

urls.py

from django.urls import path
from . import views

urlpatterns = [
    path('', views.index, name='index'),
    path('home', views.home, name='home'),
    path('home_2', views.home_2, name='home_2'),
    path('home_3', views.home_3, name='home_3'),
    path('dashboard', views.dashboard, name='dashboard'),
]
index.html

<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport"
          content="width=device-width, initial-scale=1">

    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.1.0/dist/css/bootstrap.min.css"
          rel="stylesheet">

    <script src="https://unpkg.com/sweetalert/dist/sweetalert.min.js"></script>

    <title>Intrusion Detection System</title>
    {% load static %}
</head>

<body>
<nav class="navbar navbar-dark bg-dark">
    <div class="container">
        <a class="navbar-brand" href="/">
            Intrusion Detection System
        </a>
    </div>
</nav>

<section class="vh-100 gradient-custom">
    <div class="container py-4 h-100">
        <div class="row d-flex justify-content-center align-items-center h-100">
            <div class="col-12 col-md-8 col-lg-6 col-xl-5">
                <div class="card bg-dark text-white">
                    <div class="card-body p-3 text-center">

                        <h2 class="fw-bold mb-4">Login</h2>

                        <form method="POST">
                            {% csrf_token %}

                            <input type="text"
                                   name="loginusername"
                                   class="form-control mb-4"
                                   placeholder="Username"
                                   required>

                            <input type="password"
                                   name="loginpassword"
                                   class="form-control mb-4"
                                   placeholder="Password"
                                   required>

                            <button class="btn btn-outline-light btn-lg px-5"
                                    name="login"
                                    type="submit">
                                Login
                            </button>
                        </form>

                    </div>
                </div>
            </div>
        </div>
    </div>
</section>
</body>
</html>

dashboard.html
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">

    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.1.0/dist/css/bootstrap.min.css"
          rel="stylesheet">

    <title>Intrusion Detection System</title>
    {% load static %}
</head>

<body>

<nav class="navbar navbar-dark bg-dark">
    <div class="container">
        <a class="navbar-brand" href="/">
            Intrusion Detection System
        </a>
    </div>
</nav>

<div class="container text-center mt-5">

    <h2>Data Insights</h2>

    <div class="row row-cols-1 row-cols-md-2 g-4 mt-3">

        <div class="col">
            <div class="card shadow p-3">
                <h3>Protocol Type</h3>
                <img src="{% static 'myapp/protocol_type.png' %}"
                     alt="Protocol Type">
            </div>
        </div>

        <div class="col">
            <div class="card shadow p-3">
                <h3>Attack Type</h3>
                <img src="{% static 'myapp/attack_type.png' %}"
                     alt="Attack Type">
            </div>
        </div>

        <div class="col">
            <div class="card shadow p-3">
                <h3>Attack Type Count</h3>
                <table class="table table-dark table-striped">
                    <tr>
                        <th>DoS</th>
                        <th>Normal</th>
                        <th>Probe</th>
                        <th>R2L</th>
                        <th>U2R</th>
                    </tr>
                    <tr>
                        <td>{{ dos }}</td>
                        <td>{{ normal }}</td>
                        <td>{{ probe }}</td>
                        <td>{{ r2l }}</td>
                        <td>{{ u2r }}</td>
                    </tr>
                </table>
            </div>
        </div>

        <div class="col">
            <div class="card shadow p-3">
                <h3>Model Training & Testing Score</h3>
                <table class="table table-dark table-striped">
                    <tr>
                        <th>Training</th>
                        <th>Testing</th>
                    </tr>
                    <tr>
                        <td>{{ 0.99996 }}</td>
                        <td>{{ 0.98966 }}</td>
                    </tr>
                </table>
            </div>
        </div>

    </div>

    <form method="POST">
        {% csrf_token %}
        <button class="btn btn-dark btn-lg mt-4" type="submit">
            Start Detection
        </button>
    </form>

</div>

</body>
</html>

requirements.txt

Django
pandas
numpy
matplotlib
seaborn
scikit-learn
joblib


