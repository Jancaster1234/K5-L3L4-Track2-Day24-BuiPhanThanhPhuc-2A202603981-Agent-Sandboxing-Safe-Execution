import csv

# Mở file shipments.csv để đọc dữ liệu
with open('workspace/data/shipments.csv', 'r', encoding='utf-8') as csvfile:
    reader = csv.DictReader(csvfile)
    # Dữ liệu sẽ được ghi vào file fees.csv
    with open('workspace/out/fees.csv', 'w', encoding='utf-8', newline='') as feefile:
        writer = csv.DictWriter(feefile, fieldnames=['ma_van_don', 'phí'])
        writer.writeheader()
        # Duyệt từng dòng trong file shipments.csv
        for row in reader:
            # Tính phí theo công thức
            phi = 15000 + 2000 * float(row['can_nang_kg']) + 300 * float(row['khoang_cach_km'])
            # Ghi dữ liệu vào file fees.csv
            writer.writerow({'ma_van_don': row['ma_van_don'], 'phí': phi})