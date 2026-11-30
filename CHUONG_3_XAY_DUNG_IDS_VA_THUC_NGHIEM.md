# CHƯƠNG 3. XÂY DỰNG HỆ THỐNG IDS VÀ THỰC NGHIỆM

Nhóm xây dựng hai nhánh phát hiện DDoS và SSH Brute Force trong cùng một hệ thống IDS. Mỗi nhánh có dữ liệu và quy trình tiền xử lý riêng. Khi triển khai trong mạng máy ảo, cả hai nhánh dùng chung bộ thu lưu lượng và bảng điều khiển.

Các mô hình được đánh giá trên tập kiểm tra có nhãn. Sau khi tích hợp, nhóm thử nghiệm hệ thống trong mạng máy ảo để quan sát quá trình thu dữ liệu, phân loại và hiển thị cảnh báo.

## 3.1. Mô hình hệ thống và môi trường triển khai

Mô hình tổng quan của hệ thống IDS gồm ba phần chính.

- **Huấn luyện mô hình học máy**
- **Thu thập lưu lượng và trích xuất đặc trưng**
- **Phát hiện và cảnh báo**

Nhóm làm sạch dữ liệu có nhãn và chọn đặc trưng cho từng nhánh. Sau đó, nhóm huấn luyện và đánh giá Random Forest và LightGBM. Các mô hình được lưu cùng danh sách đặc trưng đầu vào để đưa vào IDS.

Khi hệ thống vận hành, bộ thu gom các gói tin quan sát được thành flow và tính đặc trưng. Bộ phát hiện chuyển mỗi flow đến nhánh DDoS hoặc SSH rồi dùng mô hình đã lưu để phân loại. Bảng điều khiển hiển thị kết quả phân loại và cảnh báo khi mô hình gắn cờ flow.

Để thử nghiệm hệ thống, nhóm thiết lập mạng nội bộ mô phỏng trên VMware như Hình 3.1. Dịch vụ web và SSH được đặt trên cùng một máy Ubuntu Server. Máy IDS Ubuntu Desktop đảm nhiệm việc thu thập lưu lượng, phân loại và hiển thị cảnh báo. Hai máy còn lại cung cấp lưu lượng thử trong mạng mô phỏng.

<p align="center">
  <img src="reports/figures/ch3_vm_environment.png" alt="Bốn máy ảo trong môi trường thử nghiệm IDS, gồm hai máy tạo lưu lượng thử, máy chủ dịch vụ và máy IDS quan sát lưu lượng, nhận nhật ký SSH" width="600">
</p>

*Hình 3.1. Môi trường mạng máy ảo dùng để thử nghiệm IDS.*

**Bảng 3.1. Vai trò và địa chỉ IP của các máy ảo**

| Máy ảo | IPv4 trong mạng mô phỏng | Vai trò |
| --- | --- | --- |
| Kali Linux | `192.168.247.10` | Tạo lưu lượng thử cho dịch vụ web và SSH |
| Bot Ubuntu | `192.168.247.11` | Cung cấp nguồn lưu lượng thứ hai trong lượt thử dịch vụ web |
| Victim Ubuntu Server | `192.168.247.20` | Chạy Apache2 và OpenSSH. Lưu các sự kiện xác thực SSH |
| IDS Ubuntu Desktop | `192.168.247.30` | Thu và tổng hợp gói tin, phân loại flow, nhận sự kiện nhật ký SSH và hiển thị kết quả |

Máy IDS giám sát thụ động lưu lượng trao đổi với Victim. Máy Victim xử lý các kết nối web và SSH.

Thông tin xác thực SSH được mã hóa trên đường truyền. Nhóm thu thêm các sự kiện xác thực thất bại từ nhật ký Victim để đối chiếu với dự đoán trên flow.

## 3.2. Chuẩn bị dữ liệu, huấn luyện và đánh giá mô hình

Nhóm dùng hai bộ dữ liệu riêng để xây dựng mô hình phát hiện DDoS và SSH Brute Force. Trong mỗi nhánh, nhóm chuẩn bị dữ liệu rồi dùng cùng tập huấn luyện và tập kiểm tra để so sánh Random Forest với LightGBM.

### 3.2.1. Nhánh DDoS

#### 3.2.1.1. Dữ liệu đầu vào và khảo sát nhãn

Nhóm tải 19 tệp CSV từ CIC-DDoS2019 lên Kaggle dưới tên `model_IDS` để lấy mẫu và huấn luyện. Hình 3.2 cho thấy danh sách tệp, phần xem trước của `DrDoS_DNS.csv` và dung lượng 32,37 GB .

<p align="center">
  <img src="reports/figures/ch3_kaggle_ddos_dataset.png" alt="Bộ dữ liệu model_IDS trên Kaggle gồm 19 CSV từ CIC-DDoS2019, đang xem trước tệp DrDoS_DNS.csv" width="620">
</p>

*Hình 3.2. Bộ dữ liệu DDoS được tải lên Kaggle để chuẩn bị và huấn luyện mô hình.*

Tệp `DrDoS_DNS.csv` đang được xem trong Hình 3.2 có 88 cột. Khi tạo bảng mẫu v2, notebook chọn ngay 46 đặc trưng và cột `Label` ở bước đọc CSV, nên bảng mẫu dùng cho huấn luyện có 47 cột.

Trên Kaggle, nhóm đọc lần lượt cột `Label` của từng tệp để thống kê số bản ghi theo nhãn. Kết quả khảo sát ghi nhận 153.960 flow `BENIGN` và 18 nhãn tấn công. Nhóm dùng số bản ghi sẵn có của từng nhãn để xác định số mẫu sẽ lấy ở bước sau.

#### 3.2.1.2. Tiền xử lý và lựa chọn đặc trưng

Nhóm chọn các đặc trưng mà bộ thu IDS có thể tính khi hệ thống vận hành. Bảng 3.2 trình bày cách xử lý từng nhóm cột trong dữ liệu DDoS.

**Bảng 3.2. Cách xử lý các nhóm cột trong dữ liệu DDoS**

| Nhóm cột | Ví dụ về cột hoặc đặc trưng | Cách xử lý |
| --- | --- | --- |
| Cột định danh và thời gian | Mã flow, địa chỉ IP và cổng ở hai đầu, dấu thời gian | Loại khỏi đầu vào để giảm phụ thuộc vào môi trường thu dữ liệu |
| Cột phụ | `Unnamed: 0`, `SimillarHTTP` | Loại cột số thứ tự dư và cột dạng văn bản |
| Nhãn | `Label` | Giữ để lấy mẫu theo nhãn gốc, sau đó dùng để tạo nhãn đầu ra `y` |
| Đặc trưng của flow | `Protocol`, thời lượng, số gói và số byte theo từng chiều, tốc độ trao đổi, khoảng thời gian giữa các gói và cờ TCP | Chọn 46 đặc trưng làm đầu vào `X` |

Thời lượng flow và thời gian giữa các gói được tính bằng micro giây (µs). Tệp `ddos_feature_manifest_v2.json` lưu đầy đủ tên và thứ tự 46 đặc trưng để bộ phát hiện đưa đúng các cột vào mô hình.

**Chuẩn hóa tên cột khi đọc.** Nhóm dùng `strip()` để bỏ khoảng trắng ở đầu và cuối tên cột. Tên đã chuẩn hóa được dùng để đối chiếu với danh sách cột cần giữ và được áp dụng cho từng khối dữ liệu sau khi đọc.

Notebook đọc CSV theo khối 200.000 dòng. Tham số `usecols` giới hạn các cột được nạp ở 46 đặc trưng và cột `Label`.

```python
wanted_columns = set(DDOS_FEATURES) | {"Label"}
chunks = pd.read_csv(
    path,
    usecols=lambda column: column.strip() in wanted_columns,
    chunksize=200_000,
    low_memory=False,
)
```

**Chuyển kiểu và xử lý giá trị thiếu, vô cực.** Trong mỗi khối, nhóm chuyển các cột đặc trưng về dạng số. Dữ liệu thiếu, giá trị không chuyển được sang số và giá trị vô cực được đưa về `NaN`, sau đó điền 0 vào các ô này. Cách xử lý ở mức từng ô giữ lại flow và nhãn tương ứng để phục vụ bước lấy mẫu.

#### 3.2.1.3. Lấy mẫu, mã hóa nhãn và chia tập dữ liệu

**Giữ mẫu tạm.** Khi đọc từng khối trên Kaggle, notebook giữ tối đa 150.000 flow `BENIGN` và tối đa 10.000 flow cho mỗi nhãn tấn công gốc. Các giới hạn này áp dụng cho số flow giữ tạm trước khi chọn mẫu cho tập cuối.

**Chọn mẫu cho tập cuối.** Nhóm lấy 150.000 flow `BENIGN` và phân bổ tổng cộng 50.000 flow tấn công cho 18 nhãn gốc. Phần lớn các nhãn tấn công đóng góp khoảng 2.980 flow mỗi nhãn. Với nhãn có ít bản ghi, nhóm lấy toàn bộ mẫu sẵn có rồi phân bổ phần còn thiếu cho những nhãn còn đủ dữ liệu.

Sau khi gộp và xáo trộn các mẫu, nhóm thu được bảng `df` gồm 200.000 dòng và 47 cột, với 46 đặc trưng và một cột nhãn.

Nhóm lấy 46 đặc trưng theo đúng thứ tự để tạo đầu vào `X` và áp dụng lại quy tắc làm sạch. Cột `Label` được tách ra để tạo dãy nhãn `y`. Nhóm mã hóa `BENIGN` thành 0 và gộp các nhãn tấn công đã lấy mẫu vào lớp DDoS, mã hóa thành 1.

```python
X = df[DDOS_FEATURES].copy()
X = X.apply(pd.to_numeric, errors="coerce")
X = X.replace([np.inf, -np.inf], np.nan)
X = X.fillna(0)
y = df["Label"].astype(str).str.upper().str.strip().ne("BENIGN").astype(int)
```

Kết quả trước khi chia tập là `X` có kích thước `(200000, 46)`, `y` có 200.000 nhãn và các cột đầu vào có 0 giá trị thiếu, 0 giá trị vô cực.

Sau khi có bảng đặc trưng `X` và dãy nhãn `y`, nhóm dùng `train_test_split` để dành 20% số flow cho kiểm tra. Tham số `stratify=y` giữ tỷ lệ giữa hai lớp khi chia, còn `random_state=42` giúp tạo lại cùng cách chia khi dùng lại dữ liệu.

```python
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)
```

Phép chia giữ tỷ lệ 3:1 giữa lớp bình thường và lớp DDoS trong cả hai tập. Bảng 3.3 ghi số lượng và tỷ lệ từng lớp theo tổng số flow của mỗi tập.

**Bảng 3.3. Phân bố flow DDoS sau khi chia tập**

| Tập dữ liệu | Flow bình thường | Flow DDoS | Tổng số flow |
| --- | ---: | ---: | ---: |
| Huấn luyện | 120.000 (75,0%) | 40.000 (25,0%) | 160.000 |
| Kiểm tra | 30.000 (75,0%) | 10.000 (25,0%) | 40.000 |

#### 3.2.1.4. Huấn luyện và kết quả trên tập kiểm tra

Nhóm huấn luyện Random Forest và LightGBM trên cùng 160.000 flow và cùng bộ 46 đặc trưng. Trong lượt huấn luyện v2 trên Kaggle, nhóm đặt 200 cây cho Random Forest và 200 vòng tăng cường cho LightGBM. Cả hai dùng giá trị khởi tạo ngẫu nhiên 42 và trọng số cân bằng theo tần suất lớp trong tập huấn luyện.

Nhóm đánh giá hai mô hình trên cùng 40.000 flow kiểm tra, gồm 30.000 flow bình thường và 10.000 flow DDoS. Nhãn dự đoán được đối chiếu với nhãn của tập kiểm tra. Bảng 3.4 ghi Accuracy trên toàn tập và Precision, Recall, F1-score của lớp DDoS.

**Bảng 3.4. Kết quả trên tập kiểm tra DDoS**

| Thuật toán | Accuracy | Precision | Recall | F1-score |
| --- | ---: | ---: | ---: | ---: |
| Random Forest | 99,945% | 99,980% | 99,800% | 99,890% |
| LightGBM | 99,963% | 99,950% | 99,900% | 99,925% |

<p align="center">
  <img src="models/ddos_v2/ddos_random_forest_v2_confusion_matrix.png" alt="Ma trận nhầm lẫn của Random Forest trên tập kiểm tra DDoS" width="420">
</p>

*Hình 3.3. Ma trận nhầm lẫn của Random Forest trên tập kiểm tra DDoS.*

<p align="center">
  <img src="models/ddos_v2/ddos_lightgbm_v2_confusion_matrix.png" alt="Ma trận nhầm lẫn của LightGBM trên tập kiểm tra DDoS" width="420">
</p>

*Hình 3.4. Ma trận nhầm lẫn của LightGBM trên tập kiểm tra DDoS.*

Hình 3.3 và Hình 3.4 cho thấy LightGBM nhận diện đúng 9.990 flow DDoS, nhiều hơn Random Forest 10 flow. Ở lớp bình thường, Random Forest cảnh báo nhầm 2 flow và LightGBM cảnh báo nhầm 5 flow. Trong phép kiểm tra này, LightGBM đạt Recall và F1-score cao hơn, còn Random Forest đạt Precision cao hơn.

Lượt huấn luyện được ghi nhận mất khoảng 17,87 giây với Random Forest và 5,14 giây với LightGBM.

Notebook xuất hai tệp mô hình `ddos_random_forest_v2.joblib` và `ddos_lightgbm_v2.joblib`, kèm danh sách 46 đặc trưng và bảng kết quả kiểm tra. Khi tích hợp nhánh DDoS, nhóm đưa hai mô hình và danh sách đặc trưng vào bộ phát hiện.

### 3.2.2. Nhánh SSH Brute Force

#### 3.2.2.1. Dữ liệu đầu vào và lọc nhãn

Nhánh SSH sử dụng tệp `Tuesday-WorkingHours.pcap_ISCX.csv` của CICIDS2017. Tệp gốc có 445.909 flow với ba nhãn `BENIGN`, `FTP-Patator` và `SSH-Patator`. 

Nhóm chuẩn hóa tên cột và bỏ khoảng trắng thừa trong nhãn, sau đó lọc giữ `BENIGN` và `SSH-Patator`. Sau bước lọc, tập dữ liệu còn 437.971 flow.

Dữ liệu `BENIGN` của ngày này có lưu lượng từ nhiều dịch vụ. Khi vận hành, nhánh SSH chỉ nhận các flow TCP đi đến cổng 22. Sự khác nhau về phạm vi dữ liệu cần được tính đến khi đối chiếu kết quả trên tập kiểm tra với kết quả trong mạng máy ảo.

#### 3.2.2.2. Tiền xử lý và lựa chọn đặc trưng

Nhóm dùng `prepare_ssh_dataset.py` để chuyển các cột dữ liệu về dạng số. Giá trị vô cực và giá trị không chuyển được sang số được đưa về `NaN`.

Nhóm loại 261 dòng có giá trị thiếu ở các cột được kiểm tra. Sau khi loại thêm 22.015 dòng trùng trên toàn bộ các cột, nhóm thu được tệp `ssh_benign_clean.csv` gồm 415.695 flow.

Nhóm chọn 45 đặc trưng theo danh sách đầu vào của nhánh SSH. Danh sách gồm các thống kê như thời lượng, số gói, số byte và thời gian giữa các gói. Các trường như giao thức và cổng đích phục vụ việc chọn nhánh khi IDS vận hành. Bộ phát hiện lấy 45 cột đặc trưng theo tên và thứ tự ghi trong tệp `ssh_feature_manifest_v1.json`. 

Sau khi chọn cột, một số dòng chỉ khác nhau ở những cột đã bỏ trở thành trùng nhau trên cả 45 đặc trưng và cột nhãn. Nhóm dùng `prepare_ssh_train_ready.py` để kiểm tra lại giá trị thiếu, vô cực và loại thêm 37.434 dòng trùng.

Tệp `ssh_train_ready.csv` sau bước này có 378.261 flow, gồm 375.042 flow `BENIGN` và 3.219 flow `SSH-Patator`. Mỗi dòng có 45 đặc trưng và một cột nhãn.

Nhóm gắn tệp này vào notebook trên Kaggle để lấy mẫu và huấn luyện. Hình 3.5 ghi lại tệp được chọn ở mục **Input**.

<div style="position: relative; overflow: hidden; width: 100%; max-width: 620px; aspect-ratio: 1015 / 625; margin: 0 auto;">
  <img src="reports/figures/ch3_ssh_kaggle_train_ready.png" alt="Tệp ssh_train_ready.csv trên Kaggle, hiển thị tên tệp, số cột và một phần các dòng dữ liệu" width="620" style="position: absolute; display: block; max-width: none; width: 155.7635%; height: auto; left: -54.6798%; top: -26.4%; margin: 0;">
</div>

*Hình 3.5. Tệp dữ liệu SSH sau tiền xử lý được gắn làm đầu vào trên Kaggle.*

Tệp trước lấy mẫu còn 16 flow `BENIGN` có thời lượng âm. Giá trị nhỏ nhất của `Flow Duration` trong Hình 3.5 là −4 µs. Các giá trị âm hữu hạn này vẫn còn sau bước loại giá trị thiếu, vô cực và dòng trùng.

#### 3.2.2.3. Lấy mẫu, mã hóa nhãn và chia tập dữ liệu

Để giảm chênh lệch số mẫu giữa hai lớp, nhóm lấy ngẫu nhiên 15.000 flow `BENIGN` và giữ toàn bộ 3.219 flow `SSH-Patator`. Sau khi lấy mẫu, nhóm tách `Label` ra khỏi 45 cột đầu vào và mã hóa `BENIGN` thành 0, `SSH-Patator` thành 1.

Nhóm chia 18.219 flow theo tỷ lệ 80:20, phân tầng theo nhãn và cố định giá trị khởi tạo ngẫu nhiên ở 42. Bảng 3.5 cho thấy tỷ lệ hai lớp được giữ gần như nhau trong hai tập.

**Bảng 3.5. Phân bố flow SSH sau khi chia tập**

| Tập dữ liệu | Flow bình thường | Flow SSH-Patator | Tổng số flow |
| --- | ---: | ---: | ---: |
| Huấn luyện | 12.000 (82,3%) | 2.575 (17,7%) | 14.575 |
| Kiểm tra | 3.000 (82,3%) | 644 (17,7%) | 3.644 |

#### 3.2.2.4. Huấn luyện và kết quả trên tập kiểm tra

Nhóm dùng cùng 14.575 flow huấn luyện với 45 đặc trưng cho hai thuật toán. Random Forest được đặt 200 cây và tính trọng số theo phân bố nhãn trong tập mẫu dùng để xây dựng từng cây. Với LightGBM, nhóm đặt 200 vòng tăng cường và tính trọng số theo tần suất lớp trên tập huấn luyện. Cả hai dùng giá trị khởi tạo ngẫu nhiên 42.

Nhóm dùng hai mô hình đã huấn luyện để dự đoán trên cùng 3.644 flow kiểm tra. Bảng 3.6 trình bày kết quả đối chiếu với nhãn của các flow này. Precision, Recall và F1-score được tính theo lớp *SSH-Patator*.

**Bảng 3.6. Kết quả trên tập kiểm tra SSH Brute Force**

| Thuật toán | Accuracy | Precision | Recall | F1-score |
| --- | ---: | ---: | ---: | ---: |
| Random Forest | 99,863% | 100,000% | 99,224% | 99,610% |
| LightGBM | 99,918% | 99,844% | 99,689% | 99,767% |

Hình 3.6 ghi lại đầu ra đánh giá Random Forest trên Kaggle. Giá trị `accuracy` ở phần đầu ảnh tương ứng với 99,863% trên 3.644 flow kiểm tra. Dòng Accuracy bên dưới hiển thị `1.00` do làm tròn đến hai chữ số thập phân.

<p align="center">
  <img src="reports/figures/ch3_ssh_random_forest_kaggle_metrics.png" alt="Đầu ra Kaggle ghi Accuracy 99,863% của Random Forest trên 3.644 flow kiểm tra SSH" width="490">
</p>

*Hình 3.6. Kết quả đánh giá Random Forest của nhánh SSH trên Kaggle.*

<p align="center">
  <img src="models/ssh_v1_artifacts/ssh_random_forest_v1_confusion_matrix.png" alt="Ma trận nhầm lẫn của Random Forest trên tập kiểm tra SSH Brute Force" width="420">
</p>

*Hình 3.7. Ma trận nhầm lẫn của Random Forest trên tập kiểm tra SSH Brute Force.*

<p align="center">
  <img src="models/ssh_v1_artifacts/ssh_lightgbm_v1_confusion_matrix.png" alt="Ma trận nhầm lẫn của LightGBM trên tập kiểm tra SSH Brute Force" width="420">
</p>

*Hình 3.8. Ma trận nhầm lẫn của LightGBM trên tập kiểm tra SSH Brute Force.*

Hình 3.7 và Hình 3.8 cho thấy LightGBM phát hiện 642 trong 644 flow tấn công, nhiều hơn Random Forest 3 flow. Random Forest đạt Precision 100% vì toàn bộ 639 flow mà mô hình gắn cờ đều mang nhãn *SSH-Patator*. Mô hình vẫn bỏ sót 5 flow tấn công, thể hiện ở chỉ số Recall. 

Nhóm lưu hai mô hình vào `ssh_random_forest_v1.joblib` và `ssh_lightgbm_v1.joblib`, kèm danh sách 45 đặc trưng và bảng kết quả kiểm tra. Bộ phát hiện nạp mô hình và danh sách đặc trưng tương ứng khi xử lý flow ở nhánh SSH.

Trong mỗi nhánh, các chỉ số được tính trên tập kiểm tra có nhãn, tạo bằng cách chia ngẫu nhiên 80:20 theo từng flow và phân tầng theo nhãn trong cùng bộ dữ liệu. Khả năng phân loại trên các phiên thu độc lập cần được đánh giá riêng. Các lượt thử trên máy ảo giúp nhóm quan sát hoạt động của mô hình sau khi tích hợp vào IDS.

## 3.3. Thu thập lưu lượng và tích hợp hệ thống

Bộ phát hiện trên máy IDS nạp các mô hình đã lưu và danh sách đặc trưng tương ứng để phân loại flow mới.

Hình 3.9 thể hiện đường xử lý từ bộ thu gói tin đến bảng điều khiển. Trang SSH còn nhận các sự kiện xác thực từ nhật ký của Victim theo một đường riêng.

<p align="center">
  <img src="reports/figures/ids_flow_and_ssh_log_pipeline.png" alt="Đường phân loại flow mạng và đường tiếp nhận nhật ký xác thực từ máy chủ SSH tới bảng điều khiển" width="560">
</p>

*Hình 3.9. Quy trình xử lý lưu lượng và tiếp nhận sự kiện xác thực SSH.*

### 3.3.1. Thu gói và trích xuất đặc trưng

Bộ thu dùng Scapy để đọc gói tin trên giao diện mạng của máy IDS. Với TCP và UDP, bộ thu gom gói thành flow dựa trên địa chỉ IP, cổng ở hai đầu và giao thức.

Gói hướng đến Victim được tính ở chiều đi, gói từ Victim trả về được tính ở chiều về. Từ các gói thuộc cùng flow, bộ thu tính thời lượng của flow và các thống kê như số gói, số byte, thời gian giữa các gói theo từng chiều.

Thời điểm xuất bản ghi tùy thuộc vào điều kiện hoàn tất của flow. Ví dụ, flow SSH có thể được xuất sau khi kết nối TCP kết thúc hoặc khi hết thời gian chờ gói tiếp theo. Vì thế, một sự kiện xác thực có thể đã xuất hiện trong nhật ký trong khi bộ thu vẫn đang tổng hợp các gói của kết nối đó.

### 3.3.2. Chọn nhánh và phân loại

Bộ phát hiện đọc các bản ghi mới theo lô, tối đa 250 bản ghi mỗi lượt. Flow TCP có cổng đích 22 được chuyển vào nhánh SSH. Các flow còn lại trong phạm vi giám sát được chuyển vào nhánh DDoS.

Bộ phát hiện sắp xếp các cột theo danh sách đặc trưng của từng nhánh, rồi dùng mô hình đang được chọn trên bảng điều khiển để phân loại. Kết quả được lưu trong SQLite.

Bảng điều khiển lấy kết quả mới theo chu kỳ khoảng hai giây. Từ lúc lưu lượng phát sinh đến lúc kết quả xuất hiện, hệ thống còn cần thời gian để hoàn tất flow, đọc lô và phân loại. Vì vậy, nhóm mô tả hệ thống là giám sát gần thời gian thực. 

### 3.3.3. Hiển thị cảnh báo và đối chiếu nhật ký SSH

Trang DDoS hiển thị tổng số flow đã xử lý, số flow được dự đoán là DDoS và tỷ lệ flow được gắn cờ trong lô gần nhất. Danh sách cảnh báo cho biết hệ thống đã ghi nhận các dự đoán này ở những lô nào.

Trang SSH hiển thị hai nhóm số liệu, gồm dự đoán trên flow và số lần xác thực thất bại ghi trong nhật ký Victim. Ứng dụng phát cảnh báo dựa trên nhật ký khi ghi nhận ít nhất 10 lần thất bại từ cùng một địa chỉ trong 60 giây.

Trong một lượt thử, bộ đếm xác thực thất bại tăng trong khi trang SSH vẫn chưa có flow. Nhóm đối chiếu trạng thái bộ thu với thời điểm cập nhật tệp flow để xác định dữ liệu đã đi đến bước nào.

Khi số flow đã phân loại lớn hơn 0 và số flow gắn cờ bằng 0, bộ phát hiện đã có dữ liệu đầu vào. Kết quả khi đó cho thấy mô hình xếp các flow đã xử lý vào lớp bình thường.

## 3.4. Thực nghiệm và kết quả trong mạng máy ảo

Nhóm thử nghiệm IDS với dịch vụ web và SSH trên Victim. Trong mỗi lượt, nhóm ghi nhận thuật toán được chọn, số flow đã xử lý và cảnh báo hiển thị để kiểm tra đường xử lý từ bộ thu đến bảng điều khiển. Riêng với SSH, nhóm ghi thêm số liệu từ nhật ký xác thực trên máy chủ để đối chiếu với dự đoán trên flow.

### 3.4.1. Kịch bản DDoS dạng HTTP Flood

Nhóm chọn HTTP Flood để quan sát cách hệ thống phân loại lưu lượng hướng đến dịch vụ web. Máy Kali và Bot Ubuntu đóng vai trò hai nguồn phát lưu lượng. Bảng 3.7 cùng Hình 3.10 và Hình 3.11 ghi lại kết quả của hai lượt thử ngày 27/10/2026 trên trang tổng quan của phiên bản giao diện khi đó.

**Bảng 3.7. Kết quả quan sát trong kịch bản HTTP Flood**

| Chỉ số | Random Forest | LightGBM |
| --- | ---: | ---: |
| Tổng flow đã phân loại | 45.927 | 45.000 |
| Flow được dự đoán là DDoS | 867 | 5.665 |
| Flow được dự đoán là bình thường | 45.060 | 39.335 |
| Tỷ lệ flow gắn cờ trên tổng số flow | 1,89% | 12,59% |
| Tỷ lệ flow gắn cờ trong lô gần nhất | 2,4% | 11,2% |

<p align="center">
  <img src="reports/demo_2026-10-27/ddos_random_forest.png" alt="Bảng điều khiển DDoS với Random Forest ghi nhận 867 flow được dự đoán là DDoS" width="620">
</p>

*Hình 3.10. Kết quả lượt thử HTTP Flood với Random Forest.*

<p align="center">
  <img src="reports/demo_2026-10-27/ddos_lightgbm.png" alt="Bảng điều khiển DDoS với LightGBM ghi nhận 5.665 flow được dự đoán là DDoS" width="620">
</p>

*Hình 3.11. Kết quả lượt thử HTTP Flood với LightGBM.*

Trong cả hai lượt, bảng điều khiển đều ghi nhận cảnh báo liên quan đến hai nguồn lưu lượng hướng đến Victim. Lượt dùng LightGBM có tỷ lệ flow được gắn cờ trên tổng số flow cao hơn.

Tỷ lệ trên tổng số flow được tính từ toàn bộ flow đã xử lý đến thời điểm chụp. Tỷ lệ của lô gần nhất được tính riêng trên các flow mới nhất và có thể thay đổi sau mỗi lần cập nhật.

Hai thuật toán được thử ở hai lượt riêng với số flow khác nhau. Các flow chưa có nhãn đối chứng, nên Bảng 3.7 cho biết số flow được gắn cờ trong từng lượt. Muốn so sánh trực tiếp khả năng phát hiện, cần đánh giá hai thuật toán trên cùng tập flow có nhãn.

Mức ảnh hưởng đến dịch vụ web cần được đánh giá bằng các số đo từ máy chủ, chẳng hạn tỷ lệ yêu cầu lỗi hoặc thời gian phản hồi. 

### 3.4.2. Kịch bản dò mật khẩu SSH

Ở kịch bản SSH, nhóm kiểm tra hai chức năng trong cùng một lượt. Hệ thống tiếp nhận các lần xác thực thất bại từ Victim và phân loại flow nhận được từ bộ thu trên máy IDS. Bảng 3.8 tóm tắt hai lượt thử được chụp ngày 04/11/2026.

**Bảng 3.8. Kết quả quan sát trong kịch bản dò mật khẩu SSH**

| Chỉ số | Random Forest | LightGBM |
| --- | ---: | ---: |
| Xác thực thất bại ghi trong nhật ký Victim | 59 | 58 |
| Flow SSH được IDS phân loại | 12 | 11 |
| Flow SSH được mô hình gắn cờ | 1 | 0 |
| Tỷ lệ flow được mô hình gắn cờ | 8,3% | 0% |
| Cảnh báo từ nhật ký SSH | Có | Có |
| Cảnh báo từ mô hình | Có | Chưa ghi nhận |

<p align="center">
  <img src="reports/demo_2026-11-04/ssh_random_forest_final.png" alt="Bảng điều khiển SSH với Random Forest hiển thị 59 lần xác thực thất bại và 1 trong 12 flow bị gắn cờ" width="620">
</p>

*Hình 3.12. Kết quả lượt thử SSH với Random Forest.*

<p align="center">
  <img src="reports/demo_2026-11-04/ssh_lightgbm_final.png" alt="Bảng điều khiển SSH với LightGBM hiển thị 58 lần xác thực thất bại và 0 trong 11 flow bị gắn cờ" width="620">
</p>

*Hình 3.13. Kết quả lượt thử SSH với LightGBM.*

Cả hai lượt đều có cảnh báo từ nhật ký xác thực. Random Forest gắn cờ 1 trong 12 flow. LightGBM xếp cả 11 flow đã xử lý trong lượt thử vào lớp bình thường.

Nhật ký đếm số lần xác thực thất bại, còn mô hình đưa ra dự đoán cho từng flow. Một kết nối SSH có thể chứa nhiều lần xác thực, nên số lần thất bại ghi trên máy chủ có thể lớn hơn số flow IDS phân loại.

Trên tập kiểm tra có nhãn, LightGBM đạt Recall cao hơn Random Forest. Lượt thử LightGBM trên máy ảo ở Hình 3.13 chưa ghi nhận cảnh báo từ mô hình.

Dữ liệu bình thường khi huấn luyện có flow từ nhiều dịch vụ, còn nhánh SSH khi vận hành chỉ xử lý flow TCP đi đến cổng 22. Cách tạo flow và sự khác nhau giữa hai lượt thử cũng cần được xem xét. Muốn xác định nguyên nhân của chênh lệch, cần kiểm tra thêm trên nhiều phiên độc lập có dữ liệu đối chứng. 

## 3.5. Kết chương

Chương 3 đã trình bày cách nhóm chuẩn bị dữ liệu, huấn luyện các mô hình và tích hợp hai nhánh phát hiện vào cùng một IDS. Trong cả hai nhánh, kết quả trên tập kiểm tra có nhãn cho thấy LightGBM bỏ sót ít flow tấn công hơn và Random Forest cảnh báo nhầm ít flow bình thường hơn.

Trong mạng máy ảo, hệ thống đã thu thập và phân loại flow cho cả hai kịch bản. Hai lượt thử HTTP Flood đều có cảnh báo từ mô hình. Với SSH, nhật ký tạo cảnh báo ở cả hai lượt, còn mô hình tạo cảnh báo ở lượt dùng Random Forest. Việc hiển thị cả hai nguồn giúp người xem đối chiếu số lần xác thực thất bại với dự đoán trên flow.
