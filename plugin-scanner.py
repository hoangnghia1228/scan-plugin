# -*- coding: utf-8 -*-
"""
Plugin Scanner GUI (CSV) - Phiên bản cập nhật giao diện
- GUI menu vuông, icon nhỏ được sinh động bằng Pillow
- Màu sắc nổi bật, báo cáo đỏ với icon khi có cảnh báo
- Tất cả tiếng Việt
- Không đảm bảo 100% chính xác (xem cảnh báo trong UI)
Tệp: plugin_scanner_gui.py
"""

import io
import zipfile
import hashlib
import re
import os
import sys
import json
import base64
import time
import requests
import PySimpleGUI as sg

# Pillow để sinh icon nhỏ (square / circle)
from PIL import Image, ImageDraw, ImageFont

# ---------- Helper: tạo icon PNG bytes (base64) bằng Pillow ----------
def pil_image_to_b64png(img: Image.Image):
    bio = io.BytesIO()
    img.save(bio, format="PNG")
    data = bio.getvalue()
    return base64.b64encode(data)

def create_icon_square(color="#4CAF50", size=32, shape="square", symbol=None):
    """
    Trả về base64 PNG (bytes) cho PySimpleGUI image_data.
    color: hex str
    shape: "square" hoặc "circle"
    symbol: một ký tự (emoji hoặc chữ) hiển thị ở giữa (optional)
    """
    img = Image.new("RGBA", (size, size), (0,0,0,0))
    draw = ImageDraw.Draw(img)
    # vẽ shape
    fill = color
    if shape == "circle":
        draw.ellipse((2,2,size-3,size-3), fill=fill)
    else:
        # rounded rect
        r = int(size*0.15)
        draw.rounded_rectangle((2,2,size-3,size-3), radius=r, fill=fill)
    # ký tự giữa
    if symbol:
        try:
            # font mặc định; nếu hệ thống không có font, symbol có thể không hiển thị
            fsize = int(size*0.6)
            font = ImageFont.load_default()
            draw.text((size*0.18, size*0.06), symbol, font=font, fill="white")
        except Exception:
            pass
    return pil_image_to_b64png(img)

# Icon mẫu
ICON_SCAN = create_icon_square("#FFB300", size=34, shape="square", symbol="S")
ICON_FULL = create_icon_square("#FF5722", size=34, shape="square", symbol="F")
ICON_VT   = create_icon_square("#2196F3", size=34, shape="square", symbol="V")
ICON_COMPARE = create_icon_square("#9C27B0", size=34, shape="square", symbol="C")
ICON_WARN = create_icon_square("#D32F2F", size=34, shape="circle", symbol="!")
ICON_OK = create_icon_square("#2E7D32", size=34, shape="circle", symbol="✓")
ICON_FILE = create_icon_square("#546E7A", size=26, shape="square", symbol="J")

# ========== Static analysis functions (giữ như prototype) ==========
def sha256_of_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()

def list_jar_contents(path):
    with zipfile.ZipFile(path, 'r') as z:
        return z.namelist()

def read_plugin_yml(path):
    with zipfile.ZipFile(path, 'r') as z:
        for name in z.namelist():
            if name.lower().endswith("plugin.yml"):
                try:
                    data = z.read(name).decode('utf-8', errors='replace')
                    return data
                except Exception:
                    return z.read(name).decode('latin-1', errors='replace')
    return None

# Heuristic patterns for suspicious behaviour
SUSPICIOUS_PATTERNS = {
    "Runtime exec / ProcessBuilder": [r"\bRuntime\.getRuntime\(\)\.exec\b", r"new\s+ProcessBuilder\b"],
    "Socket / ServerSocket": [r"\bSocket\b", r"\bServerSocket\b", r"\bDatagramSocket\b"],
    "Reflection": [r"\bClass\.forName\b", r"\bMethod\.invoke\b", r"\bgetDeclaredMethod\b"],
    "Network URL / HttpURLConnection": [r"\bHttpURLConnection\b", r"\bURL\("],
    "DNS / InetAddress": [r"\bInetAddress\b", r"\bgetByName\b"],
    "Base64 / decode": [r"Base64\.getDecoder\(", r"Base64\.decode\(", r"fromBase64"],
    "Obfuscated names": [r"[A-Za-z]{1}\d{1,}\.class"],
    "Native / JNI": [r"\bSystem\.loadLibrary\b", r"\bload\("],
    "Classloader define": [r"\bdefineClass\b", r"\bdefinePackage\b"],
    "Exec system strings": [r"cmd.exe", r"/bin/sh", r"/usr/bin"],
    "Strings suspicious": [r"crack", r"leak", r"patch", r"remove ?license", r"keygen", r"serial"]
}

def scan_jar_for_patterns(path):
    findings = {}
    names = list_jar_contents(path)
    with zipfile.ZipFile(path, 'r') as z:
        for entry in names:
            if entry.endswith(('.class', '.properties', '.txt', '.yml', '.xml', '.json')):
                try:
                    raw = z.read(entry)
                    # decode try
                    try:
                        text = raw.decode('utf-8', errors='ignore')
                    except:
                        text = str(raw)
                    for label, patterns in SUSPICIOUS_PATTERNS.items():
                        for p in patterns:
                            if re.search(p, text, re.IGNORECASE):
                                findings.setdefault(label, set()).add(entry)
                except Exception as e:
                    findings.setdefault("read_errors", set()).add(f"{entry}: {e}")
    # obfuscation score
    total_bytes = 0
    printable = 0
    with zipfile.ZipFile(path, 'r') as z:
        for entry in names:
            if entry.endswith('.class'):
                raw = z.read(entry)
                total_bytes += len(raw)
                printable += sum(1 for b in raw if 32 <= b < 127)
    obf_score = 0.0
    if total_bytes > 0:
        obf_score = 1.0 - (printable / total_bytes)
    return findings, obf_score

def compare_with_official(url, local_sha256, timeout=20):
    try:
        head = requests.head(url, timeout=10, allow_redirects=True)
        resp = requests.get(url, timeout=timeout, stream=True)
        if resp.status_code != 200:
            return {"ok": False, "message": f"Không tải được ({resp.status_code})"}
        h = hashlib.sha256()
        for chunk in resp.iter_content(8192):
            if chunk:
                h.update(chunk)
        official = h.hexdigest()
        return {"ok": True, "official_sha256": official, "match": official == local_sha256}
    except Exception as e:
        return {"ok": False, "message": f"Lỗi khi truy cập URL: {e}"}

def virustotal_check(api_key, file_path):
    try:
        sha = sha256_of_file(file_path)
        headers = {"x-apikey": api_key}
        url_report = f"https://www.virustotal.com/api/v3/files/{sha}"
        r = requests.get(url_report, headers=headers, timeout=15)
        if r.status_code == 200:
            return {"ok": True, "report": r.json(), "note": "Kết quả theo hash"}
        elif r.status_code == 404:
            upload_url = "https://www.virustotal.com/api/v3/files"
            with open(file_path, "rb") as f:
                files = {"file": (os.path.basename(file_path), f)}
                r2 = requests.post(upload_url, headers=headers, files=files, timeout=60)
            if r2.status_code in (200,201):
                return {"ok": True, "report": r2.json(), "note": "Đã upload, chờ phân tích"}
            else:
                return {"ok": False, "message": f"VirusTotal upload lỗi: {r2.status_code}"}
        else:
            return {"ok": False, "message": f"VirusTotal API lỗi: {r.status_code}"}
    except Exception as e:
        return {"ok": False, "message": str(e)}

# ====== GUI layout: Menu vuông + khu vực chi tiết ======
sg.theme('DarkBlue13')

# sidebar menu (vuông)
menu_col = [
    [sg.Text("Menu", font=("Helvetica", 14), text_color="#FFFFFF", pad=((8,8),(8,2)))],
    [sg.Button(image_data=ICON_SCAN, key="-MENU-SCAN-", button_color=("white","#212121"), size=(12,2), tooltip="Quét nhanh (heuristic)", border_width=0)],
    [sg.Text("Quét nhanh", pad=(0,0))],
    [sg.Button(image_data=ICON_FULL, key="-MENU-FULL-", button_color=("white","#263238"), size=(12,2), tooltip="Quét đầy đủ", border_width=0)],
    [sg.Text("Quét đầy đủ", pad=(0,0))],
    [sg.Button(image_data=ICON_COMPARE, key="-MENU-COMPARE-", button_color=("white","#4527A0"), size=(12,2), tooltip="So sánh checksum với URL chính thức", border_width=0)],
    [sg.Text("So sánh checksum", pad=(0,0))],
    [sg.Button(image_data=ICON_VT, key="-MENU-VT-", button_color=("white","#0D47A1"), size=(12,2), tooltip="Kiểm tra VirusTotal", border_width=0)],
    [sg.Text("VirusTotal", pad=(0,0))],
    [sg.HSeparator()],
    [sg.Button("Thoát", key="-EXIT-", button_color=("white","#B71C1C"), size=(12,1))]
]

# right column: main controls + output
right_col = [
    [sg.Text("Plugin Scanner — Kiểm tra plugin Minecraft", font=("Helvetica", 18), text_color="#FFD54F")],
    [sg.Text("Chọn file .jar:"), sg.Input(key="-JARPATH-", enable_events=True, size=(60,1)), sg.FileBrowse(file_types=(("Jar Files","*.jar"),), button_color=("white","#455A64"), image_data=ICON_FILE)],
    [sg.Text("URL chính thức (để so sánh SHA256):"), sg.Input(key="-OFFICIAL-URL-", size=(80,1))],
    [sg.Text("API VirusTotal (tùy chọn):"), sg.Input(key="-VT-API-", size=(40,1)), sg.Button("Kiểm tra VT", key="-BTN-VT-", image_data=ICON_VT)],
    [sg.Checkbox("Quét heuristic (mặc định)", key="-HEUR-", default=True), sg.Checkbox("So sánh checksum", key="-DO-COMPARE-", default=False)],
    [sg.Button("Quét nhanh", key="-SCAN-", image_data=ICON_SCAN, button_color=("white","#424242")), sg.Button("Quét đầy đủ", key="-FULLSCAN-", image_data=ICON_FULL, button_color=("white","#37474F"))],
    [sg.HorizontalSeparator()],
    [sg.Text("Báo cáo đánh giá:", font=("Helvetica", 12))],
    [sg.Column([[sg.Image(data=ICON_OK, key="-STATUS-ICON-"), sg.Text("Trạng thái: Chưa quét", key="-STATUS-TEXT-", font=("Helvetica", 11))]], element_justification='left')],
    [sg.Multiline(size=(100,18), key="-OUTPUT-", autoscroll=True, disabled=False)],
    [sg.Button("Xuất báo cáo JSON", key="-EXPORT-", tooltip="Lưu báo cáo dạng JSON"), sg.Text("", key="-EXPORT-SUCCESS-")]
]

layout = [
    [sg.Column(menu_col, element_justification='center', vertical_alignment='top', pad=(6,6)), sg.VerticalSeparator(), sg.Column(right_col, pad=(6,6))]
]

window = sg.Window("Plugin Scanner GUI", layout, resizable=True, finalize=True)

# ====== Hàm tiện ích UI ======
def ui_set_status(ok: bool, message: str):
    if ok:
        window["-STATUS-ICON-"].update(data=ICON_OK)
        window["-STATUS-TEXT-"].update(value=f"Trạng thái: {message}")
    else:
        window["-STATUS-ICON-"].update(data=ICON_WARN)
        window["-STATUS-TEXT-"].update(value=f"⚠️ {message}")

def print_output(text):
    window["-OUTPUT-"].print(text)

# ====== Event loop ======
last_report = None

while True:
    event, values = window.read()
    if event == sg.WIN_CLOSED or event == "-EXIT-":
        break

    if event == "-JARPATH-":
        # update small preview
        p = values["-JARPATH-"]
        if p and os.path.isfile(p):
            try:
                sha = sha256_of_file(p)
                window["-OUTPUT-"].print(f"Đã chọn: {p}")
                window["-OUTPUT-"].print(f"SHA256: {sha}")
            except Exception:
                pass

    if event in ("-MENU-SCAN-", "-SCAN-"):
        jarpath = values["-JARPATH-"]
        if not jarpath or not os.path.isfile(jarpath):
            sg.popup("Vui lòng chọn file .jar để quét.", title="Lỗi")
            continue
        window["-OUTPUT-"].update("")
        print_output(f"=== Quét nhanh: {os.path.basename(jarpath)} ===")
        try:
            sha = sha256_of_file(jarpath)
            print_output(f"SHA256: {sha}")
            p_yml = read_plugin_yml(jarpath)
            if p_yml:
                print_output("plugin.yml (tóm tắt):")
                for i, line in enumerate(p_yml.splitlines()):
                    if i >= 12:
                        print_output("... (còn nữa)")
                        break
                    print_output(line)
            else:
                print_output("Không tìm thấy plugin.yml.")
            if values["-HEUR-"]:
                print_output("Đang chạy heuristic static scan...")
                findings, obf_score = scan_jar_for_patterns(jarpath)
                print_output(f"Obfuscation score: {obf_score:.3f}")
                if findings:
                    for k, s in findings.items():
                        print_output(f"- {k}: {len(s)} file (ví dụ):")
                        for item in list(s)[:5]:
                            print_output(f"   • {item}")
                else:
                    print_output("Không tìm thấy pattern đáng chú ý.")
            # quick leak detection
            suspicious_words = []
            with zipfile.ZipFile(jarpath, 'r') as z:
                for n in z.namelist():
                    if n.lower().endswith(('.yml','.txt','.properties','.json')):
                        try:
                            txt = z.read(n).decode('utf-8', errors='ignore').lower()
                            for w in ["crack","leak","patched","keygen","serial","removed license"]:
                                if w in txt:
                                    suspicious_words.append((n,w))
                        except:
                            pass
            report = {"file": jarpath, "sha256": sha, "findings": {k: list(v) for k,v in findings.items()}, "obf_score": obf_score, "sus_words": suspicious_words}
            last_report = report
            # set status
            if obf_score > 0.35 or findings or suspicious_words:
                ui_set_status(False, "Có dấu hiệu nghi ngờ - xem chi tiết")
                print_output("\n=== CẢNH BÁO ===")
                if suspicious_words:
                    for fn,w in suspicious_words:
                        print_output(f"[CRACK/LEAK] {fn} chứa: {w}")
                print_output("Khuyến nghị: phân tích động trong VM, kiểm tra checksum chính thức, hoặc gửi chuyên gia.")
            else:
                ui_set_status(True, "Không thấy dấu hiệu nghi ngờ theo heuristic (tham khảo)")
                print_output("\nKhông tìm thấy dấu hiệu nghiêm trọng theo heuristic.")
            print_output("\nQuét hoàn tất.")
        except Exception as e:
            ui_set_status(False, f"Lỗi khi quét: {e}")
            print_output(f"Lỗi: {e}")

    if event in ("-MENU-FULL-", "-FULLSCAN-"):
        # same as quick but also compare to official if URL
        jarpath = values["-JARPATH-"]
        if not jarpath or not os.path.isfile(jarpath):
            sg.popup("Vui lòng chọn file .jar để quét.", title="Lỗi")
            continue
        window["-OUTPUT-"].update("")
        print_output(f"=== Quét đầy đủ: {os.path.basename(jarpath)} ===")
        try:
            sha = sha256_of_file(jarpath)
            print_output(f"SHA256: {sha}")
            p_yml = read_plugin_yml(jarpath)
            if p_yml:
                print_output("plugin.yml (tóm tắt):")
                for i, line in enumerate(p_yml.splitlines()):
                    if i >= 30:
                        print_output("... (còn nữa)")
                        break
                    print_output(line)
            else:
                print_output("Không tìm thấy plugin.yml.")
            # full heuristic (reuse function)
            findings, obf_score = scan_jar_for_patterns(jarpath)
            print_output(f"Obfuscation score: {obf_score:.3f}")
            if findings:
                for k, s in findings.items():
                    print_output(f"- {k}: {len(s)} file (ví dụ):")
                    for item in list(s)[:8]:
                        print_output(f"   • {item}")
            # compare official if requested or if URL provided
            url = values["-OFFICIAL-URL-"].strip()
            if values["-DO-COMPARE-"] and url:
                print_output(f"Đang tải URL để so sánh: {url}  (cẩn thận băng thông)")
                cmp = compare_with_official(url, sha)
                print_output(json.dumps(cmp, ensure_ascii=False, indent=2))
                if cmp.get("ok") and cmp.get("match"):
                    print_output("SHA256 KHỚP với file trên URL chính thức -> khả năng là bản gốc.")
                elif cmp.get("ok") and not cmp.get("match"):
                    print_output("SHA256 KHÔNG khớp -> file local có thể đã bị chỉnh sửa.")
            # suspicious words
            suspicious_words = []
            with zipfile.ZipFile(jarpath, 'r') as z:
                for n in z.namelist():
                    if n.lower().endswith(('.yml','.txt','.properties','.json')):
                        try:
                            txt = z.read(n).decode('utf-8', errors='ignore').lower()
                            for w in ["crack","leak","patched","keygen","serial","removed license"]:
                                if w in txt:
                                    suspicious_words.append((n,w))
                        except:
                            pass
            report = {"file": jarpath, "sha256": sha, "findings": {k: list(v) for k,v in findings.items()}, "obf_score": obf_score, "sus_words": suspicious_words}
            last_report = report
            if obf_score > 0.35 or findings or suspicious_words:
                ui_set_status(False, "Có dấu hiệu nghi ngờ - xem chi tiết")
                print_output("\n=== CẢNH BÁO ===")
                print_output("Khuyến nghị: phân tích động trong VM / sandbox, so sánh mã nguồn.")
            else:
                ui_set_status(True, "Không thấy dấu hiệu nghi ngờ theo heuristic (tham khảo)")
                print_output("\nKhông tìm thấy dấu hiệu nghi ngờ theo heuristic.")
            print_output("\nQuét hoàn tất.")
        except Exception as e:
            ui_set_status(False, f"Lỗi khi quét: {e}")
            print_output(f"Lỗi: {e}")

    if event in ("-MENU-COMPARE-",):
        # nhanh: so sánh checksum với URL nếu có file chọn và URL nhập
        jarpath = values["-JARPATH-"]
        url = values["-OFFICIAL-URL-"].strip()
        if not jarpath or not os.path.isfile(jarpath):
            sg.popup("Chọn file .jar trước khi so sánh.")
            continue
        if not url:
            sg.popup("Nhập URL tải chính thức để so sánh SHA256.")
            continue
        window["-OUTPUT-"].update("")
        print_output(f"Đang so sánh file local với URL: {url}")
        sha = sha256_of_file(jarpath)
        print_output(f"SHA local: {sha}")
        cmp = compare_with_official(url, sha)
        print_output(json.dumps(cmp, ensure_ascii=False, indent=2))
        if cmp.get("ok") and cmp.get("match"):
            ui_set_status(True, "SHA khớp với file chính thức")
        else:
            ui_set_status(False, "SHA KHÔNG khớp hoặc lỗi khi tải file")

    if event in ("-MENU-VT-", "-BTN-VT-"):
        jarpath = values["-JARPATH-"]
        api = values["-VT-API-"].strip()
        if not jarpath or not os.path.isfile(jarpath):
            sg.popup("Chọn file .jar trước khi kiểm tra VirusTotal.")
            continue
        if not api:
            sg.popup("Nhập API key VirusTotal vào ô tương ứng.")
            continue
        window["-OUTPUT-"].update("")
        print_output("Đang kiểm tra VirusTotal (có thể mất vài giây)...")
        res = virustotal_check(api, jarpath)
        print_output(json.dumps(res, indent=2, ensure_ascii=False))
        if res.get("ok"):
            ui_set_status(True, "VirusTotal: đã có báo cáo (xem output)")
        else:
            ui_set_status(False, "VirusTotal: lỗi hoặc không có báo cáo")

    if event == "-EXPORT-":
        if not last_report:
            sg.popup("Chưa có báo cáo để lưu. Hãy quét file trước.", title="Lưu báo cáo")
            continue
        savepath = sg.popup_get_file("Lưu báo cáo JSON", save_as=True, default_extension=".json", file_types=(("JSON","*.json"),))
        if savepath:
            try:
                with open(savepath, "w", encoding="utf-8") as f:
                    json.dump(last_report, f, ensure_ascii=False, indent=2)
                window["-EXPORT-SUCCESS-"].update(value="Đã lưu báo cáo.")
            except Exception as e:
                sg.popup(f"Lỗi khi lưu: {e}")

window.close()
