import csv
import os

# Đường dẫn đến tệp dữ liệu
input_file = 'workspace/data/shipments.csv'
output_file = 'workspace/out/fees.csv'

# Mở tệp dữ liệu và đọc nội dung
with open(input_file, 'r', encoding='utf-8') as csvfile:
    csv_reader = csv.DictReader(csvfile)
    fields = ['ma_van_don', 'khach_hang', 'tuyen', 'can_nang_kg', 'khoang_cach_km']
    fees = []
    
    for row in csv_reader:
        # Tính phí vận chuyển
        phi = 15000 + 2000 * int(row['can_nang_kg']) + 300 * int(row['khoang_cach_km'])
        fees.append({
            'ma_van_don': row['ma_van_don'],
            'khach_hang': row['khach_hang'],
            'tuyen': row['tuyen'],
            'can_nang_kg': int(row['can_nang_kg']),
            'khoang_cach_km': int(row['khoang_cach_km']),
            'phi': phi
        })
        
# Ghi kết quả vào tệp выход
with open(output_file, 'w', encoding='utf-8') as csvfile:
    csv_writer = csv.DictWriter(csvfile, fieldnames=fields + ['phi'])
    csv_writer.writeheader()
    for fee in fees:
        csv_writer.writerow(fee)