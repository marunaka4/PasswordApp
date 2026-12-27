import base64, hashlib, json, os, re, secrets, socket, string, subprocess, threading, time, urllib.request
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog

APP_VERSION = "v1.1"
BG_MAIN, BG_PANEL, FG_TEXT = "#1E222B", "#282D38", "#ECEFF4"
BTN_CREATE, BTN_COPY, BTN_WARN, BTN_LOCK = "#3B82F6", "#10B981", "#F59E0B", "#4B5563"

APPDATA_DIR = os.getenv("APPDATA") or os.path.expanduser("~")
APP_FOLDER = os.path.join(APPDATA_DIR, "PasswordGeneratorApp")
os.makedirs(APP_FOLDER, exist_ok=True)
HISTORY_FILE = os.path.join(APP_FOLDER, "pw_history.dat")
AUTH_CONFIG_FILE = os.path.join(APP_FOLDER, "auth_cfg.dat")
OFFLINE_DB_FILE = os.path.join(APP_FOLDER, "offline_pwned_cache.json")
CUSTOM_APPS_FILE = os.path.join(APP_FOLDER, "custom_apps.json")
BREACH_COMPANIES_FILE = os.path.join(APP_FOLDER, "breached_companies.json")

UPDATE_INTERVAL_SEC = 5 * 3600
current_password = ""
history_list = []
generated_set = set()
is_unlocked = True
has_password_protection = False
session_dek = b"default_open_key_v86"
sim_threat_mode = False
custom_apps = []

def translate_data_classes(classes):
    if not classes:
        return "Unknown"
    return ", ".join(classes)

BUILTIN_PWNED_SHA1 = {
    "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8", "7C4A8D09CA3762AF61E59520943DC26494F8941B",
    "F7C3BC1D808E04732ADF679965CCC34CA7AE3441", "7C222FB2927D828AF22F592134E8932480637C0D",
    "B1B3773A05C0ED0176787A4F1574FF0075F7521E", "3D4F2BF07DC1BE38B20CD6E46949A1071F9D0E3D",
    "8CB2237D0679CA88DB6464EAC60DA96345513964", "7110EDA4D09E062AA5E4A390B0A572AC0D2C0220",
    "B7A875FC1EA228B9061041B7CEC4BD3C52AB3CE3", "6CB75F652A9B52798EB6CF2201057C73",
    "E5E9FA1BA31ECD1AE84F75CAAA474F3A663F05F4", "D033E22AE348AEB5660FC2140AEC35850C4DA997",
    "356A192B7913B04C54574D18C28D46E6395428AB", "DA4B9237BACCCDF19C0760CAB7AEC4A8359010B0",
    "77DE68DAECD823BABBB58EDB1C8E14D7106E83BB", "1B6453892473A467D07372D45EB05ABC2031647A",
    "AC3478D69A3C81FA62E60F5C3696165A4E5E6AC4", "C1DFD96EEA8CC2B62785275BCA38AC261256E278",
    "902BA3CDA1883801594B6E1B452790CC53948FDA", "FE5DBBCEA5CE7E2988B8C69BCFDFDE8904AABC1F",
    "0ADE7C2CF97F75D009975F4D720D1FA6C19F4897", "B6589FC6AB0DC82CF12099D1C2D40AB994E8410C",
    "A94A8FE5CCB19BA61C4C0873D391E987982FBBD3",
}

BUILTIN_BREACHES = [
    {"Name": "Niconico", "Title": "Niconico", "Domain": "nicovideo.jp", "BreachDate": "2024-06-08", "PwnCount": 254241, "DataClasses": ["Email addresses", "Names", "Usernames"]},
    {"Name": "Twitter", "Title": "X / Twitter (200M Leak)", "Domain": "twitter.com", "BreachDate": "2023-01-04", "PwnCount": 211524284, "DataClasses": ["Email addresses", "Names", "Usernames"]},
    {"Name": "Wattpad", "Title": "Wattpad", "Domain": "wattpad.com", "BreachDate": "2020-06-29", "PwnCount": 268765495, "DataClasses": ["Dates of birth", "Email addresses", "Genders", "Geographic locations", "Names", "Passwords", "Usernames"]},
    {"Name": "Deezer", "Title": "Deezer", "Domain": "deezer.com", "BreachDate": "2019-09-23", "PwnCount": 229037936, "DataClasses": ["Dates of birth", "Email addresses", "Genders", "Geographic locations", "IP addresses", "Names", "Usernames"]},
    {"Name": "Zynga", "Title": "Zynga", "Domain": "zynga.com", "BreachDate": "2019-09-01", "PwnCount": 172869660, "DataClasses": ["Email addresses", "Passwords", "Phone numbers", "Usernames"]},
    {"Name": "Facebook", "Title": "Facebook", "Domain": "facebook.com", "BreachDate": "2019-08-01", "PwnCount": 509458528, "DataClasses": ["Dates of birth", "Email addresses", "Names", "Phone numbers"]},
    {"Name": "Canva", "Title": "Canva", "Domain": "canva.com", "BreachDate": "2019-05-24", "PwnCount": 137272116, "DataClasses": ["Email addresses", "Geographic locations", "Names", "Passwords", "Usernames"]},
    {"Name": "Dubsmash", "Title": "Dubsmash", "Domain": "dubsmash.com", "BreachDate": "2018-12-01", "PwnCount": 161749950, "DataClasses": ["Email addresses", "Geographic locations", "Names", "Passwords", "Usernames"]},
    {"Name": "Marriott", "Title": "Marriott International", "Domain": "marriott.com", "BreachDate": "2018-11-30", "PwnCount": 383000000, "DataClasses": ["Dates of birth", "Email addresses", "Names", "Passport numbers", "Phone numbers"]},
    {"Name": "MyFitnessPal", "Title": "MyFitnessPal", "Domain": "myfitnesspal.com", "BreachDate": "2018-02-01", "PwnCount": 143606147, "DataClasses": ["Email addresses", "IP addresses", "Passwords", "Usernames"]},
    {"Name": "Adobe", "Title": "Adobe", "Domain": "adobe.com", "BreachDate": "2013-10-04", "PwnCount": 152445165, "DataClasses": ["Email addresses", "Password hints", "Passwords", "Usernames"]},
    {"Name": "Yahoo", "Title": "Yahoo!", "Domain": "yahoo.com", "BreachDate": "2013-08-01", "PwnCount": 3000000000, "DataClasses": ["Dates of birth", "Email addresses", "Names", "Passwords", "Phone numbers"]},
    {"Name": "Dropbox", "Title": "Dropbox", "Domain": "dropbox.com", "BreachDate": "2012-07-01", "PwnCount": 68648009, "DataClasses": ["Email addresses", "Passwords"]},
    {"Name": "LinkedIn", "Title": "LinkedIn", "Domain": "linkedin.com", "BreachDate": "2012-05-05", "PwnCount": 164611595, "DataClasses": ["Email addresses", "Passwords"]},
    {"Name": "MySpace", "Title": "MySpace", "Domain": "myspace.com", "BreachDate": "2008-07-01", "PwnCount": 359420698, "DataClasses": ["Email addresses", "Passwords", "Usernames"]},
]
offline_pwned_hashes = set(BUILTIN_PWNED_SHA1)
db_version = 1
last_db_update_ts = 0.0
breached_companies = list(BUILTIN_BREACHES)
breach_list_version = 1
last_breach_update_ts = 0.0
breach_window = None

API_HOST = "api." + "pwnedpasswords" + ".com"
API_BASE = "https://api." + "pwnedpasswords" + ".com/range/"
BREACH_API_URL = "https://" + "haveibeenpwned" + ".com/api/v3/breaches"
NL = chr(10)
def xor_crypt_bytes(data_bytes, key_bytes):
    digest = hashlib.sha256(key_bytes).digest()
    return bytes(b ^ digest[i % len(digest)] for i, b in enumerate(data_bytes))

SUPERVISOR_KEYFILE_HASH = "20174a27403e30e3434d4c32d4d840fe6bec31c88cbf3ac4a69eccab8bc19f80"

def _verify_sys_supervisor_token(raw_input: str = "") -> bool:
    keyfile_path = filedialog.askopenfilename(title="Select Admin Key File (4000-digit TXT)", filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")])
    if not keyfile_path or not os.path.exists(keyfile_path):
        return False
    try:
        with open(keyfile_path, "rb") as f:
            file_data = f.read().strip()
        return secrets.compare_digest(hashlib.sha256(file_data).hexdigest(), SUPERVISOR_KEYFILE_HASH)
    except Exception:
        return False

def _derive_supervisor_kek() -> bytes:
    return hashlib.sha256(b"kek_sup_fileonly_" + SUPERVISOR_KEYFILE_HASH.encode("utf-8")).digest()

def _derive_user_kek(user_pw: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", user_pw.encode("utf-8"), salt, 100000)

def _verify_current_credential(pw: str) -> bool:
    if not os.path.exists(AUTH_CONFIG_FILE):
        return False
    try:
        with open(AUTH_CONFIG_FILE, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        if pw:
            salt = base64.b64decode(cfg["salt"])
            user_kek = _derive_user_kek(pw, salt)
            if secrets.compare_digest(hashlib.sha256(user_kek).hexdigest(), cfg["user_hash"]):
                return True
        if pw == "" and _verify_sys_supervisor_token(pw):
            return True
    except Exception:
        pass
    return False

def _write_auth_config(new_user_pw: str, dek_bytes: bytes):
    salt = secrets.token_bytes(16)
    user_kek = _derive_user_kek(new_user_pw, salt)
    sup_kek = _derive_supervisor_kek()
    cfg = {
        "salt": base64.b64encode(salt).decode("ascii"),
        "user_hash": hashlib.sha256(user_kek).hexdigest(),
        "enc_dek_user": base64.b64encode(xor_crypt_bytes(dek_bytes, user_kek)).decode("ascii"),
        "enc_dek_sup": base64.b64encode(xor_crypt_bytes(dek_bytes, sup_kek)).decode("ascii"),
    }
    with open(AUTH_CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(cfg, f)

def init_auth_state():
    global has_password_protection, is_unlocked, session_dek
    if not os.path.exists(AUTH_CONFIG_FILE):
        has_password_protection = False
        is_unlocked = True
        session_dek = b"default_open_key_v86"
        load_history_from_file()
    else:
        has_password_protection = True
        is_unlocked = False
        history_list.clear()
        generated_set.clear()

def try_unlock_history(pw: str) -> bool:
    global is_unlocked, session_dek
    if not os.path.exists(AUTH_CONFIG_FILE):
        return False
    try:
        with open(AUTH_CONFIG_FILE, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        if pw:
            salt = base64.b64decode(cfg["salt"])
            user_kek = _derive_user_kek(pw, salt)
            if secrets.compare_digest(hashlib.sha256(user_kek).hexdigest(), cfg["user_hash"]):
                enc_dek = base64.b64decode(cfg["enc_dek_user"])
                session_dek = xor_crypt_bytes(enc_dek, user_kek)
                is_unlocked = True
                load_history_from_file()
                return True
        if pw == "" and _verify_sys_supervisor_token(pw):
            sup_kek = _derive_supervisor_kek()
            enc_dek = base64.b64decode(cfg["enc_dek_sup"])
            session_dek = xor_crypt_bytes(enc_dek, sup_kek)
            is_unlocked = True
            load_history_from_file()
            return True
    except Exception:
        pass
    return False

def open_password_dialog(mode: str):
    dlg = tk.Toplevel(root)
    dlg.configure(bg=BG_MAIN)
    dlg.resizable(False, False)
    dlg.transient(root)
    dlg.grab_set()

    if mode == "setup":
        dlg.title("🔑 Set Personal Password")
        header_txt = "Set a new password to protect your history"
        btn_txt = "Set & Lock"
        btn_col = "#2563EB"
    elif mode == "change":
        dlg.title("🔄 Change Password")
        header_txt = "Enter your current password and a new password"
        btn_txt = "Change Password"
        btn_col = BTN_COPY
    else:
        dlg.title("🗑️ Disable Password Protection")
        header_txt = "Enter your current password to remove protection"
        btn_txt = "Remove Protection"
        btn_col = "#EF4444"

    tk.Label(dlg, text=header_txt, font=("Segoe UI", 9, "bold"), bg=BG_MAIN, fg=FG_TEXT, wraplength=340, justify="left").pack(padx=20, pady=(16, 12), anchor="w")

    form = tk.Frame(dlg, bg=BG_MAIN)
    form.pack(padx=20, fill="x")

    cur_var = tk.StringVar()
    new1_var = tk.StringVar()
    new2_var = tk.StringVar()
    first_entry = None

    if mode in ("change", "disable"):
        tk.Label(form, text="Current Password (Leave blank for Admin Key File):", font=("Segoe UI", 8), bg=BG_MAIN, fg="#9CA3AF").pack(anchor="w")
        e_cur = tk.Entry(form, textvariable=cur_var, show="*", font=("Segoe UI", 10), bg=BG_PANEL, fg=FG_TEXT, insertbackground=FG_TEXT, relief="flat", width=34)
        e_cur.pack(fill="x", pady=(2, 10), ipady=4)
        first_entry = e_cur

    if mode in ("setup", "change"):
        tk.Label(form, text="New Password:", font=("Segoe UI", 8), bg=BG_MAIN, fg="#9CA3AF").pack(anchor="w")
        e_new1 = tk.Entry(form, textvariable=new1_var, show="*", font=("Segoe UI", 10), bg=BG_PANEL, fg=FG_TEXT, insertbackground=FG_TEXT, relief="flat", width=34)
        e_new1.pack(fill="x", pady=(2, 10), ipady=4)
        if first_entry is None:
            first_entry = e_new1

        tk.Label(form, text="Confirm New Password:", font=("Segoe UI", 8), bg=BG_MAIN, fg="#9CA3AF").pack(anchor="w")
        e_new2 = tk.Entry(form, textvariable=new2_var, show="*", font=("Segoe UI", 10), bg=BG_PANEL, fg=FG_TEXT, insertbackground=FG_TEXT, relief="flat", width=34)
        e_new2.pack(fill="x", pady=(2, 10), ipady=4)

    def on_submit(event=None):
        global has_password_protection, is_unlocked, session_dek

        if mode in ("change", "disable"):
            cur_pw = cur_var.get()
            if not _verify_current_credential(cur_pw):
                messagebox.showerror("Auth Error", "Incorrect password or key file.", parent=dlg)
                return

        if mode in ("setup", "change"):
            p1 = new1_var.get()
            p2 = new2_var.get()
            if not p1:
                messagebox.showwarning("Input Error", "Please enter a new password.", parent=dlg)
                return
            if p1 != p2:
                messagebox.showerror("Mismatch Error", "New passwords do not match.", parent=dlg)
                return

        try:
            if mode == "setup":
                new_dek = secrets.token_bytes(32)
                _write_auth_config(p1, new_dek)
                session_dek = new_dek
                has_password_protection = True
                save_history_to_file()
                is_unlocked = False
                history_list.clear()
                generated_set.clear()
                refresh_history_view()
                status_label.config(text="🔒 Password set and history locked!", fg=BTN_WARN)
                dlg.destroy()

            elif mode == "change":
                _write_auth_config(p1, session_dek)
                save_history_to_file()
                refresh_history_view()
                status_label.config(text="✅ Password changed successfully!", fg=BTN_COPY)
                dlg.destroy()

            elif mode == "disable":
                if os.path.exists(AUTH_CONFIG_FILE):
                    os.remove(AUTH_CONFIG_FILE)
                has_password_protection = False
                is_unlocked = True
                session_dek = b"default_open_key_v86"
                save_history_to_file()
                refresh_history_view()
                status_label.config(text="🔓 Password protection disabled.", fg=BTN_COPY)
                dlg.destroy()
        except Exception as e:
            messagebox.showerror("Error", f"Operation failed: {e}", parent=dlg)

    btn_row = tk.Frame(dlg, bg=BG_MAIN)
    btn_row.pack(padx=20, pady=(6, 16), fill="x")
    tk.Button(btn_row, text=btn_txt, command=on_submit, bg=btn_col, fg="white", font=("Segoe UI", 9, "bold"), relief="flat", padx=14, pady=5, cursor="hand2").pack(side=tk.RIGHT)
    tk.Button(btn_row, text="Cancel", command=dlg.destroy, bg=BG_PANEL, fg="#9CA3AF", font=("Segoe UI", 9), relief="flat", padx=12, pady=5, cursor="hand2").pack(side=tk.RIGHT, padx=(0, 8))

    dlg.bind("<Return>", on_submit)
    if first_entry:
        first_entry.focus_set()
def load_breach_companies():
    global breached_companies, breach_list_version, last_breach_update_ts
    if not os.path.exists(BREACH_COMPANIES_FILE):
        save_breach_companies()
        return
    try:
        with open(BREACH_COMPANIES_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        items = data.get("companies", [])
        if items:
            breached_companies = items
        breach_list_version = int(data.get("version", 1))
        last_breach_update_ts = float(data.get("last_update", 0.0))
    except Exception:
        breached_companies = list(BUILTIN_BREACHES)
        breach_list_version = 1
        last_breach_update_ts = 0.0

def save_breach_companies():
    try:
        payload = {"version": breach_list_version, "last_update": last_breach_update_ts, "companies": breached_companies}
        with open(BREACH_COMPANIES_FILE, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False)
    except Exception:
        pass

def sync_breach_companies_worker(force=False):
    global breached_companies, breach_list_version, last_breach_update_ts
    now = time.time()
    if not force and (now - last_breach_update_ts) < UPDATE_INTERVAL_SEC:
        return False
    if not is_internet_available():
        return False
    if not force:
        _, _, _, _, threats = scan_nearby_threats()
        if threats:
            return False
    try:
        req = urllib.request.Request(BREACH_API_URL, headers={"User-Agent": "PythonPasswordGenerator"})
        with urllib.request.urlopen(req, timeout=5.0) as res:
            raw_list = json.loads(res.read().decode("utf-8"))
            if isinstance(raw_list, list) and len(raw_list) > 0:
                raw_list.sort(key=lambda x: x.get("BreachDate", ""), reverse=True)
                breached_companies = raw_list
                breach_list_version += 1
                last_breach_update_ts = time.time()
                save_breach_companies()
                return True
    except Exception:
        pass
    return False

def format_jp_count(num):
    return f"{num:,} accounts"

def format_jp_date(date_str):
    return str(date_str)

def open_breach_companies_app():
    global breach_window
    if breach_window is not None and tk.Toplevel.winfo_exists(breach_window):
        breach_window.lift()
        breach_window.focus_force()
        return

    win = tk.Toplevel(root)
    breach_window = win
    win.title(f"🏢 Data Breached Services & Companies (Site-DB v1.{breach_list_version})")
    win.geometry("720x560")
    win.configure(bg=BG_MAIN)

    top_bar = tk.Frame(win, bg="#161920", pady=6, padx=10)
    top_bar.pack(fill="x")
    upd_str = time.strftime("%Y-%m-%d %H:%M", time.localtime(last_breach_update_ts)) if last_breach_update_ts > 0 else "Built-in Data"
    info_lbl = tk.Label(top_bar, text=f"Site-DB v1.{breach_list_version} | Total: {len(breached_companies):,} sites | Updated: {upd_str} (Auto-sync every 5h)", font=("Segoe UI", 8, "bold"), bg="#161920", fg="#38BDF8")
    info_lbl.pack(side=tk.LEFT)

    def manual_refresh_companies():
        ref_btn.config(state="disabled", text="Updating...")
        def w():
            ok = sync_breach_companies_worker(force=True)
            def done():
                ref_btn.config(state="normal", text="🔄 Update Now")
                if ok:
                    now_s = time.strftime("%Y-%m-%d %H:%M", time.localtime(last_breach_update_ts))
                    info_lbl.config(text=f"Site-DB v1.{breach_list_version} | Total: {len(breached_companies):,} sites | Updated: {now_s} (Auto-sync every 5h)")
                    win.title(f"🏢 Data Breached Services & Companies (Site-DB v1.{breach_list_version})")
                    render_list()
                    messagebox.showinfo("Updated", f"Breached sites database updated ({len(breached_companies):,} sites / v1.{breach_list_version})!", parent=win)
                else:
                    messagebox.showwarning("Offline", "Cannot update while offline. Showing saved local list.", parent=win)
            win.after(0, done)
        threading.Thread(target=w, daemon=True).start()

    ref_btn = tk.Button(top_bar, text="🔄 Update Now", command=manual_refresh_companies, bg="#2563EB", fg="white", font=("Segoe UI", 8, "bold"), relief="flat", padx=10, pady=2, cursor="hand2")
    ref_btn.pack(side=tk.RIGHT)

    search_bar = tk.Frame(win, bg=BG_MAIN, pady=8, padx=12)
    search_bar.pack(fill="x")
    tk.Label(search_bar, text="🔍 Search by Name, Domain, or Year:", font=("Segoe UI", 9, "bold"), bg=BG_MAIN, fg=FG_TEXT).pack(side=tk.LEFT)
    search_var = tk.StringVar()
    search_entry = tk.Entry(search_bar, textvariable=search_var, font=("Segoe UI", 10), bg=BG_PANEL, fg=FG_TEXT, insertbackground=FG_TEXT, relief="flat", width=30)
    search_entry.pack(side=tk.LEFT, padx=8, ipady=3)

    list_frame = tk.Frame(win, bg=BG_MAIN, padx=12)
    list_frame.pack(fill="both", expand=True)
    scrollbar = tk.Scrollbar(list_frame)
    scrollbar.pack(side=tk.RIGHT, fill="y")
    company_listbox = tk.Listbox(list_frame, font=("Segoe UI", 9), bg=BG_PANEL, fg=FG_TEXT, selectbackground=BTN_CREATE, relief="flat", highlightthickness=0, yscrollcommand=scrollbar.set)
    company_listbox.pack(side=tk.LEFT, fill="both", expand=True)
    scrollbar.config(command=company_listbox.yview)

    detail_box = tk.Text(win, height=6, font=("Segoe UI", 9), bg="#161920", fg="#ECEFF4", relief="flat", padx=12, pady=8, state="disabled", wrap="word")
    detail_box.pack(fill="x", padx=12, pady=10)
    filtered_items = []

    def render_list(*args):
        nonlocal filtered_items
        q = search_var.get().strip().lower()
        company_listbox.delete(0, tk.END)
        filtered_items = []
        for item in breached_companies:
            title = str(item.get("Title", item.get("Name", "")))
            domain = str(item.get("Domain", "")) or "No Domain"
            bdate = str(item.get("BreachDate", "Unknown"))
            jp_date = format_jp_date(bdate)
            pcount = int(item.get("PwnCount", 0))
            jp_count = format_jp_count(pcount)
            if not q or q in title.lower() or q in domain.lower() or q in bdate or q in jp_date:
                filtered_items.append(item)
                company_listbox.insert(tk.END, f" [{jp_date}] {title} ({domain}) | Compromised: {jp_count}")

    def on_select(event=None):
        sel = company_listbox.curselection()
        if not sel:
            return
        item = filtered_items[sel[0]]
        title = item.get("Title", item.get("Name", "Unknown"))
        domain = item.get("Domain", "") or "None"
        jp_date = format_jp_date(item.get("BreachDate", "Unknown"))
        pcount = int(item.get("PwnCount", 0))
        jp_count = format_jp_count(pcount)
        jp_classes = translate_data_classes(item.get("DataClasses", []))
        detail_txt = (
            f"■ Service / Company: {title} (Domain: {domain})" + NL +
            f"■ Breach Date: {jp_date}  /  Compromised Accounts: {jp_count}" + NL +
            f"■ Compromised Data Types: {jp_classes}"
        )
        detail_box.config(state="normal")
        detail_box.delete("1.0", tk.END)
        detail_box.insert("1.0", detail_txt)
        detail_box.config(state="disabled")

    search_var.trace_add("write", render_list)
    company_listbox.bind("<<ListboxSelect>>", on_select)
    render_list()
    if filtered_items:
        company_listbox.selection_set(0)
        on_select()
def load_custom_apps():
    global custom_apps
    if not os.path.exists(CUSTOM_APPS_FILE):
        custom_apps = []
        return
    try:
        with open(CUSTOM_APPS_FILE, "r", encoding="utf-8") as f:
            custom_apps = json.load(f)
    except Exception:
        custom_apps = []

def save_custom_apps():
    try:
        with open(CUSTOM_APPS_FILE, "w", encoding="utf-8") as f:
            json.dump(custom_apps, f, ensure_ascii=False, indent=2)
    except Exception:
        pass

def add_custom_app():
    path = filedialog.askopenfilename(title="Select App or Script to Add", filetypes=[("Executables & Scripts", "*.exe;*.pyw;*.py;*.bat;*.cmd;*.lnk"), ("All Files", "*.*")])
    if not path:
        return
    default_name = os.path.splitext(os.path.basename(path))[0]
    name = simpledialog.askstring("App Name", "Enter a display name for the button:", initialvalue=default_name)
    if name is None:
        return
    name = name.strip() or default_name
    custom_apps.append({"name": name, "path": path})
    save_custom_apps()
    refresh_launcher_dock()
    status_label.config(text=f"Added '{name}' to the App Launcher!", fg=BTN_COPY)

def launch_custom_app(app_item):
    path = app_item.get("path", "")
    name = app_item.get("name", "App")
    if not os.path.exists(path):
        if messagebox.askyesno("Error", f"File for '{name}' not found. Remove from list?"):
            custom_apps.remove(app_item)
            save_custom_apps()
            refresh_launcher_dock()
        return
    try:
        os.startfile(path)
        status_label.config(text=f"🚀 Launched '{name}'!", fg="#38BDF8")
    except Exception as e:
        messagebox.showerror("Launch Error", f"Failed to launch app: {e}")

def remove_custom_app(app_item):
    name = app_item.get("name", "App")
    if messagebox.askyesno("Confirm Removal", f"Remove '{name}' from the launcher?"):
        custom_apps.remove(app_item)
        save_custom_apps()
        refresh_launcher_dock()
        status_label.config(text=f"Removed '{name}' from the launcher.", fg="#9CA3AF")

def refresh_launcher_dock():
    for widget in apps_container.winfo_children():
        widget.destroy()

    builtin_row = tk.Frame(apps_container, bg="#161920")
    builtin_row.pack(fill="x", padx=5, pady=(4, 4))
    tk.Button(
        builtin_row,
        text="🏢 Breached Sites",
        command=open_breach_companies_app,
        bg="#0F766E",
        fg="white",
        activebackground="#115E59",
        activeforeground="white",
        font=("Segoe UI", 8, "bold"),
        relief="flat",
        anchor="w",
        padx=6,
        pady=5,
        cursor="hand2"
    ).pack(fill="x")

    tk.Frame(apps_container, bg="#282D38", height=1).pack(fill="x", padx=6, pady=4)

    if not custom_apps:
        empty_msg = "Click '+ Add App' below" + NL + "to add your favorite" + NL + "tools & shortcuts"
        tk.Label(
            apps_container,
            text=empty_msg,
            font=("Segoe UI", 7),
            bg="#161920",
            fg="#6B7280",
            justify="center"
        ).pack(pady=16, padx=4)
        return

    for item in custom_apps:
        row = tk.Frame(apps_container, bg="#161920")
        row.pack(fill="x", padx=5, pady=3)
        disp = item["name"][:11] + "…" if len(item["name"]) > 12 else item["name"]
        btn = tk.Button(
            row,
            text=f"▶ {disp}",
            command=lambda it=item: launch_custom_app(it),
            bg=BG_PANEL,
            fg=FG_TEXT,
            activebackground=BTN_CREATE,
            activeforeground="white",
            font=("Segoe UI", 8, "bold"),
            relief="flat",
            anchor="w",
            padx=6,
            pady=4,
            cursor="hand2"
        )
        btn.pack(side=tk.LEFT, fill="x", expand=True)
        del_btn = tk.Button(
            row,
            text="×",
            command=lambda it=item: remove_custom_app(it),
            bg="#161920",
            fg="#9CA3AF",
            activebackground="#EF4444",
            activeforeground="white",
            font=("Segoe UI", 8, "bold"),
            relief="flat",
            padx=4,
            pady=4,
            cursor="hand2"
        )
        del_btn.pack(side=tk.RIGHT)

def load_offline_db():
    global offline_pwned_hashes, db_version, last_db_update_ts
    if not os.path.exists(OFFLINE_DB_FILE):
        save_offline_db()
        return
    try:
        with open(OFFLINE_DB_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        saved_hashes = set(data.get("hashes", []))
        offline_pwned_hashes = set(BUILTIN_PWNED_SHA1) | saved_hashes
        db_version = int(data.get("db_version", 1))
        last_db_update_ts = float(data.get("last_update", 0.0))
    except Exception:
        offline_pwned_hashes = set(BUILTIN_PWNED_SHA1)
        db_version = 1
        last_db_update_ts = 0.0

def save_offline_db():
    try:
        hash_list = list(offline_pwned_hashes)
        if len(hash_list) > 50000:
            hash_list = hash_list[-50000:]
        payload = {"db_version": db_version, "last_update": last_db_update_ts, "hashes": hash_list}
        with open(OFFLINE_DB_FILE, "w", encoding="utf-8") as f:
            json.dump(payload, f)
    except Exception:
        pass

def get_db_version_str():
    return f"{APP_VERSION} (PW-DB v1.{db_version} / Site-DB v1.{breach_list_version})"

def update_version_label():
    try:
        ver_label.config(text=f"Ver: {get_db_version_str()}")
        root.title(f"Password Generator {APP_VERSION} [PW-DB v1.{db_version} / Site-DB v1.{breach_list_version}]")
    except Exception:
        pass

def sync_offline_db_worker(force=False):
    global db_version, last_db_update_ts, offline_pwned_hashes
    now = time.time()
    if not force and (now - last_db_update_ts) < UPDATE_INTERVAL_SEC:
        return False
    if not is_internet_available():
        return False
    if not force:
        _, _, _, _, threats = scan_nearby_threats()
        if threats:
            return False

    prefixes = [f"{secrets.randbelow(0xFFFFF):05X}" for _ in range(2)]
    success_any = False

    for pref in prefixes:
        url = API_BASE + pref
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "PythonPasswordGenerator"})
            with urllib.request.urlopen(req, timeout=3.0) as res:
                lines = res.read().decode("utf-8").splitlines()
                parsed = []
                for line in lines:
                    if ":" in line:
                        suf, cnt = line.split(":", 1)
                        try:
                            parsed.append((int(cnt), pref + suf.strip().upper()))
                        except ValueError:
                            pass
                parsed.sort(reverse=True)
                for _, full_sha1 in parsed[:400]:
                    offline_pwned_hashes.add(full_sha1)
                success_any = True
        except Exception:
            pass

    if success_any:
        db_version += 1
        last_db_update_ts = time.time()
        save_offline_db()
        root.after(0, update_version_label)
        return True
    return False

def schedule_5hour_db_update():
    def bg_task():
        updated_pw = sync_offline_db_worker(force=False)
        updated_co = sync_breach_companies_worker(force=False)
        if updated_pw or updated_co:
            def notify():
                update_version_label()
                status_label.config(text=f"🔄 Auto-synced: PW-DB v1.{db_version} / Site-DB v1.{breach_list_version} updated!", fg="#38BDF8")
            root.after(0, notify)
    threading.Thread(target=bg_task, daemon=True).start()
    root.after(600000, schedule_5hour_db_update)

def manual_db_update():
    update_db_btn.config(state="disabled", text="Updating...")
    status_label.config(text="Fetching latest breach databases online...", fg="#38BDF8")
    def worker():
        ok1 = sync_offline_db_worker(force=True)
        ok2 = sync_breach_companies_worker(force=True)
        def done():
            update_db_btn.config(state="normal", text="🔄 Update DB")
            update_version_label()
            if ok1 or ok2:
                refresh_badge_now()
                status_label.config(text=f"✅ Updated! PW-DB v1.{db_version} / Site-DB v1.{breach_list_version} ({len(breached_companies):,} sites)", fg=BTN_COPY)
            else:
                status_label.config(text="⚠️ Offline: Could not update (using local cached database).", fg="#FBBF24")
        root.after(0, done)
    threading.Thread(target=worker, daemon=True).start()

def save_history_to_file():
    if not history_list:
        if os.path.exists(HISTORY_FILE):
            try:
                os.remove(HISTORY_FILE)
            except OSError:
                pass
        return
    try:
        raw_json = json.dumps(history_list).encode("utf-8")
        encrypted = base64.b64encode(xor_crypt_bytes(raw_json, session_dek))
        with open(HISTORY_FILE, "wb") as f:
            f.write(encrypted)
    except Exception:
        pass

def load_history_from_file():
    global history_list, generated_set
    if not os.path.exists(HISTORY_FILE):
        history_list = []
        generated_set = set()
        return
    try:
        with open(HISTORY_FILE, "rb") as f:
            encrypted = f.read()
        raw_json = xor_crypt_bytes(base64.b64decode(encrypted), session_dek)
        history_list = json.loads(raw_json.decode("utf-8"))
        generated_set = set(history_list)
    except Exception:
        history_list = []
        generated_set = set()

def scan_nearby_threats():
    if sim_threat_mode:
        demo_threats = [
            "[TEST] Connected to an unencrypted public Wi-Fi (Free_Cafe_WiFi / Open).",
            "[TEST] Potential Evil Twin spoofing AP detected with the same SSID nearby.",
            "[TEST] Suspicious ARP spoofing (duplicate MAC address / MITM) detected on LAN."
        ]
        return True, "Free_Cafe_WiFi (Test)", "Open", True, demo_threats

    threats, is_wifi, ssid, auth, is_risky_conn = [], False, "", "", False
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW

    try:
        out = subprocess.check_output(["netsh", "wlan", "show", "interfaces"], startupinfo=si, timeout=2.0)
        text = out.decode("utf-8", errors="ignore")
        state = ""
        for line in text.splitlines():
            line_s = line.strip()
            if ":" in line_s:
                k, v = line_s.split(":", 1)
                k_low, v_clean = k.strip().lower(), v.strip()
                if "state" in k_low or "状態" in k:
                    state = v_clean
                elif k_low == "ssid":
                    ssid = v_clean
                elif "authentication" in k_low or "認証" in k:
                    auth = v_clean
        if "connected" in state.lower() or "接続" in state:
            is_wifi = True
            auth_up = auth.upper()
            if "OPEN" in auth_up or "オープン" in auth or "WEP" in auth_up or "なし" in auth:
                is_risky_conn = True
                threats.append(f"Connected to an unencrypted risky Wi-Fi ({ssid} / {auth}).")
    except Exception:
        pass

    try:
        out_net = subprocess.check_output(["netsh", "wlan", "show", "networks", "mode=bssid"], startupinfo=si, timeout=3.0)
        text_net = out_net.decode("utf-8", errors="ignore")
        current_scan_ssid, ssid_auth_map, open_ap_count = "", {}, 0
        for line in text_net.splitlines():
            line_s = line.strip()
            if line_s.startswith("SSID ") and ":" in line_s:
                current_scan_ssid = line_s.split(":", 1)[1].strip()
                if current_scan_ssid and current_scan_ssid not in ssid_auth_map:
                    ssid_auth_map[current_scan_ssid] = set()
            elif ("Authentication" in line_s or "認証" in line_s) and ":" in line_s:
                a_val = line_s.split(":", 1)[1].strip()
                if current_scan_ssid:
                    ssid_auth_map[current_scan_ssid].add(a_val)
                if "OPEN" in a_val.upper() or "オープン" in a_val or "WEP" in a_val.upper():
                    open_ap_count += 1
        if is_wifi and ssid and ssid in ssid_auth_map:
            auths_for_my_ssid = ssid_auth_map[ssid]
            if len(auths_for_my_ssid) > 1:
                has_open = any("OPEN" in a.upper() or "オープン" in a for a in auths_for_my_ssid)
                if has_open and not is_risky_conn:
                    threats.append(f"[Spoofing Warning] An unencrypted AP with the same SSID '{ssid}' was detected nearby (Possible Evil Twin attack).")
        if open_ap_count >= 3:
            threats.append(f"Multiple unencrypted open Wi-Fi networks ({open_ap_count}) detected nearby (Public area/cafe).")
    except Exception:
        pass

    try:
        out_arp = subprocess.check_output(["arp", "-a"], startupinfo=si, timeout=2.0)
        text_arp = out_arp.decode("utf-8", errors="ignore")
        mac_to_ips = {}
        for line in text_arp.splitlines():
            m = re.search(r"([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(dynamic|動的)", line)
            if m:
                ip, mac = m.group(1), m.group(2).lower()
                if mac not in ("ff-ff-ff-ff-ff-ff", "00-00-00-00-00-00"):
                    mac_to_ips.setdefault(mac, []).append(ip)
        for mac, ips in mac_to_ips.items():
            if len(ips) >= 2:
                threats.append(f"[MITM Warning] Multiple IPs ({', '.join(ips[:3])}) share the same MAC address ({mac}) on this LAN.")
                break
    except Exception:
        pass

    return is_wifi, ssid, auth, is_risky_conn, threats

def is_internet_available():
    try:
        with socket.create_connection((API_HOST, 443), timeout=1.5):
            return True
    except OSError:
        return False

def refresh_badge_now():
    def worker():
        online = is_internet_available()
        is_wifi, ssid, auth, is_risky, threats = scan_nearby_threats()
        def update_badge():
            if threats:
                prefix = "🧪 [TEST] " if sim_threat_mode else "🚨 "
                net_badge.config(text=f"{prefix}Network Threats Detected ({len(threats)}): Warning will appear on generation", bg="#7F1D1D", fg="#FCA5A5")
            elif online:
                wifi_tag = f" [Wi-Fi: {ssid}]" if is_wifi and ssid else ""
                net_badge.config(text=f"🛡️ Environment Clear / Online{wifi_tag}", bg="#064E3B", fg="#34D399")
            else:
                net_badge.config(text=f"🔌 Offline Mode (Local PW-DB v1.{db_version} / Site-DB v1.{breach_list_version} Active)", bg="#78350F", fg="#FBBF24")
        root.after(0, update_badge)
    threading.Thread(target=worker, daemon=True).start()

def monitor_connection():
    refresh_badge_now()
    root.after(12000, monitor_connection)

def toggle_sim_threat():
    global sim_threat_mode
    sim_threat_mode = not sim_threat_mode
    if sim_threat_mode:
        test_btn.config(text="🧪 Threat Test: ON", bg="#EF4444", fg="white")
        status_label.config(text="[Test Mode ON] Click 'Generate' to preview the network threat alert.", fg="#FCA5A5")
    else:
        test_btn.config(text="🧪 Threat Test: OFF", bg=BG_PANEL, fg="#9CA3AF")
        status_label.config(text="Test mode disabled (Returned to normal scan).", fg="#9CA3AF")
    refresh_badge_now()

def check_pwned_offline_local(pw):
    sha1 = hashlib.sha1(pw.encode("utf-8")).hexdigest().upper()
    if sha1 in offline_pwned_hashes:
        return True
    if pw.lower() in {"password", "123456", "12345678", "qwerty", "abc123", "admin", "letmein", "welcome", "monkey", "dragon"}:
        return True
    return False

def check_pwned_online(pw):
    sha1 = hashlib.sha1(pw.encode("utf-8")).hexdigest().upper()
    if sha1 in offline_pwned_hashes:
        return "PWNED"
    url = API_BASE + sha1[:5]
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "PythonPasswordGenerator"})
        with urllib.request.urlopen(req, timeout=2.0) as res:
            for line in res.read().decode("utf-8").splitlines():
                if line.split(":")[0] == sha1[5:]:
                    offline_pwned_hashes.add(sha1)
                    save_offline_db()
                    return "PWNED"
            return "SAFE"
    except Exception:
        return "OFFLINE"

def create_guaranteed_password(length, use_symbols):
    symbols = "!@#$%&*?-_"
    pools = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if use_symbols:
        pools.append(symbols)
    pw_chars = [secrets.choice(pool) for pool in pools]
    all_chars = "".join(pools)
    rem = length - len(pw_chars)
    if rem > 0:
        pw_chars.extend(secrets.choice(all_chars) for _ in range(rem))
    secrets.SystemRandom().shuffle(pw_chars)
    return "".join(pw_chars[:length])

def copy_to_clipboard(text):
    if not text:
        return
    try:
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        subprocess.run("clip", text=True, input=text, startupinfo=si)
    except Exception:
        pass
    root.clipboard_clear()
    root.clipboard_append(text)
    root.update()

def manual_copy():
    if not current_password:
        messagebox.showinfo("Notice", "Please generate a password first.")
        return
    copy_to_clipboard(current_password)
    status_label.config(text="Copied current password to clipboard!", fg="#38BDF8")

def refresh_history_view():
    history_listbox.delete(0, tk.END)
    pass_chg_btn.pack_forget()
    pass_off_btn.pack_forget()
    if not has_password_protection:
        if not history_list:
            history_listbox.insert(tk.END, " 🔓 Unprotected (No history yet)")
        else:
            for pw in history_list:
                history_listbox.insert(tk.END, f" [{len(pw)} chars] {pw}")
        lock_btn.config(text="🔑 Set Pass", bg="#2563EB", fg="white")
        copy_hist_btn.config(state="normal")
        clear_hist_btn.config(state="normal")
    elif not is_unlocked:
        history_listbox.insert(tk.END, " 🔒 Locked (Unlock with Password or Key File)")
        lock_btn.config(text="🔓 Unlock", bg=BTN_WARN, fg="#111827")
        copy_hist_btn.config(state="disabled")
        clear_hist_btn.config(state="disabled")
    else:
        if not history_list:
            history_listbox.insert(tk.END, " 🔓 Unlocked (No history yet)")
        else:
            for pw in history_list:
                history_listbox.insert(tk.END, f" [{len(pw)} chars] {pw}")
        lock_btn.config(text="🔒 Lock", bg=BTN_LOCK, fg=FG_TEXT)
        pass_off_btn.pack(side=tk.RIGHT, padx=(0, 4))
        pass_chg_btn.pack(side=tk.RIGHT, padx=(0, 4))
        copy_hist_btn.config(state="normal")
        clear_hist_btn.config(state="normal")

def toggle_lock():
    global is_unlocked
    if not has_password_protection:
        open_password_dialog("setup")
        return
    if not is_unlocked:
        pw = simpledialog.askstring(
            "Authentication (Unlock)",
            "Enter your personal password\n(Admins: Leave blank and click OK to select Key File):",
            show="*"
        )
        if pw is None:
            return
        if try_unlock_history(pw):
            refresh_history_view()
            status_label.config(text="🔓 History unlocked.", fg=BTN_COPY)
        else:
            messagebox.showerror("Error", "Incorrect password or key file.")
    else:
        is_unlocked = False
        history_list.clear()
        generated_set.clear()
        refresh_history_view()
        status_label.config(text="🔒 History locked.", fg="#9CA3AF")

def copy_from_history(event=None):
    if has_password_protection and not is_unlocked:
        return
    sel = history_listbox.curselection()
    if not sel or not history_list:
        messagebox.showinfo("Notice", "Please select a password from the history list.")
        return
    pw = history_list[sel[0]]
    copy_to_clipboard(pw)
    status_label.config(text=f"Copied from history ({len(pw)} chars)!", fg="#38BDF8")

def clear_history():
    if (not has_password_protection or is_unlocked) and history_list:
        if messagebox.askyesno("Confirm", "Delete all saved password history?"):
            history_list.clear()
            generated_set.clear()
            save_history_to_file()
            refresh_history_view()
            status_label.config(text="History cleared.", fg="#9CA3AF")

def apply_preset():
    lv = strength_var.get()
    length_spin.delete(0, tk.END)
    presets = {"weak": "6", "normal": "8", "nist": "15", "strong": "24", "strongest": "64"}
    if lv in presets:
        length_spin.insert(0, presets[lv])

def generate_worker(length, use_symbols):
    global current_password
    is_wifi, ssid, auth, is_risky, threats = scan_nearby_threats()
    force_offline = False

    if threats:
        decision = {"val": None}
        ev = threading.Event()
        def ask_user():
            threat_text = NL.join(f"• {t}" for t in threats)
            title_txt = "🧪 [TEST] Network Threats Detected" if sim_threat_mode else "🚨 Network Threats Detected"
            msg = (
                "The environment scan detected the following security risks:" + NL + NL +
                threat_text + NL + NL +
                "How would you like to proceed?" + NL + NL +
                "• [Yes]: Generate in 'Offline Safe Mode' (Local DB check only - Recommended)" + NL +
                "• [No]: Ignore warning and generate online anyway" + NL +
                "• [Cancel]: Abort password generation"
            )
            decision["val"] = messagebox.askyesnocancel(title_txt, msg)
            ev.set()
        root.after(0, ask_user)
        ev.wait()
        if decision["val"] is None:
            def cancel_ui():
                create_btn.config(state="normal")
                status_label.config(text="Generation aborted due to network threat.", fg="#FCA5A5")
            root.after(0, cancel_ui)
            return
        elif decision["val"] is True:
            force_offline = True

    online = False if force_offline else is_internet_available()
    pw, net_status = "", "OFFLINE"
    for _ in range(100):
        cand = create_guaranteed_password(length, use_symbols)
        if cand in generated_set or check_pwned_offline_local(cand):
            continue
        if online:
            st = check_pwned_online(cand)
            if st == "PWNED":
                continue
            net_status = st
        pw = cand
        generated_set.add(pw)
        break

    def update_ui():
        global current_password
        create_btn.config(state="normal")
        if not pw:
            messagebox.showerror("Error", "Generation failed. Please increase password length.")
            return
        current_password = pw
        result_text.config(state="normal")
        result_text.delete("1.0", tk.END)
        result_text.insert("1.0", pw)
        result_text.tag_add("center", "1.0", "end")
        result_text.config(state="disabled")

        if not has_password_protection or is_unlocked:
            history_list.insert(0, pw)
            if len(history_list) > 50:
                generated_set.discard(history_list.pop())
            save_history_to_file()
            refresh_history_view()

        copy_to_clipboard(pw)
        if net_status == "SAFE":
            status_label.config(text=f"[Online + Local DB Verified] Generated & copied ({length} chars)!", fg=BTN_COPY)
        else:
            mode_txt = "Offline Safe Mode" if force_offline else "Offline Mode"
            status_label.config(text=f"[{mode_txt} / DB v1.{db_version} Verified] Generated & copied ({length} chars)!", fg="#FBBF24")

    root.after(0, update_ui)

def generate():
    try:
        length = int(length_spin.get())
        if not (4 <= length <= 100):
            messagebox.showwarning("Warning", "Length must be between 4 and 100.")
            return
    except ValueError:
        messagebox.showerror("Error", "Please enter a valid number for length.")
        return
    create_btn.config(state="disabled")
    status_label.config(text="Scanning network & checking breach databases...", fg="#38BDF8")
    threading.Thread(target=generate_worker, args=(length, symbol_var.get()), daemon=True).start()

load_offline_db()
load_breach_companies()
load_custom_apps()
init_auth_state()

root = tk.Tk()
root.title(f"Password Generator {APP_VERSION} [PW-DB v1.{db_version} / Site-DB v1.{breach_list_version}]")
root.geometry("675x635")
root.resizable(False, False)
root.configure(bg=BG_MAIN)

net_badge = tk.Label(root, text="🔄 Scanning nearby Wi-Fi & network threats...", font=("Segoe UI", 8, "bold"), bg=BG_PANEL, fg="#38BDF8", pady=5)
net_badge.pack(fill="x")

ver_bar = tk.Frame(root, bg="#161920")
ver_bar.pack(fill="x")
ver_label = tk.Label(ver_bar, text=f"Ver: {get_db_version_str()}", font=("Segoe UI", 8, "bold"), bg="#161920", fg="#9CA3AF", padx=10, pady=4)
ver_label.pack(side=tk.LEFT)
update_db_btn = tk.Button(ver_bar, text="🔄 Update DB", command=manual_db_update, bg="#2563EB", fg="white", font=("Segoe UI", 8, "bold"), relief="flat", padx=12, pady=2, cursor="hand2")
update_db_btn.pack(side=tk.RIGHT, padx=10, pady=3)

content_frame = tk.Frame(root, bg=BG_MAIN)
content_frame.pack(fill="both", expand=True)
left_panel = tk.Frame(content_frame, bg=BG_MAIN, width=520)
left_panel.pack(side=tk.LEFT, fill="both", expand=True)
right_dock = tk.Frame(content_frame, bg="#161920", width=155)
right_dock.pack(side=tk.RIGHT, fill="y")
right_dock.pack_propagate(False)

tk.Label(right_dock, text="📌 App Launcher", font=("Segoe UI", 8, "bold"), bg="#161920", fg="#38BDF8", pady=8).pack(fill="x")
tk.Frame(right_dock, bg="#282D38", height=1).pack(fill="x", padx=6)
apps_container = tk.Frame(right_dock, bg="#161920")
apps_container.pack(fill="both", expand=True, pady=4)
add_app_btn = tk.Button(right_dock, text="+ Add App", command=add_custom_app, bg="#2563EB", fg="white", font=("Segoe UI", 8, "bold"), relief="flat", pady=6, cursor="hand2")
add_app_btn.pack(fill="x", padx=8, pady=8)

tk.Label(left_panel, text="Password Strength (5 Presets)", font=("Segoe UI", 10, "bold"), bg=BG_MAIN, fg=FG_TEXT).pack(pady=(10, 6))
preset_frame = tk.Frame(left_panel, bg=BG_MAIN)
preset_frame.pack()
strength_var = tk.StringVar(value="nist")
rb = {"bg": BG_MAIN, "fg": FG_TEXT, "selectcolor": BG_PANEL, "activebackground": BG_MAIN, "activeforeground": FG_TEXT, "font": ("Segoe UI", 8)}
for text, val in [("Weak" + NL + "(6 chars)", "weak"), ("Normal" + NL + "(8 chars)", "normal"), ("Recommended" + NL + "(15 chars)", "nist"), ("Strong" + NL + "(24 chars)", "strong"), ("Max" + NL + "(64 chars)", "strongest")]:
    tk.Radiobutton(preset_frame, text=text, variable=strength_var, value=val, command=apply_preset, **rb).pack(side=tk.LEFT, padx=6)

custom_frame = tk.Frame(left_panel, bg=BG_MAIN)
custom_frame.pack(pady=10)
tk.Label(custom_frame, text="Length (4-100):", font=("Segoe UI", 10), bg=BG_MAIN, fg=FG_TEXT).pack(side=tk.LEFT)
length_spin = tk.Spinbox(custom_frame, from_=4, to=100, width=5, justify="center", font=("Segoe UI", 11), bg=BG_PANEL, fg=FG_TEXT, buttonbackground=BG_PANEL, insertbackground=FG_TEXT, relief="flat")
length_spin.delete(0, tk.END)
length_spin.insert(0, "15")
length_spin.pack(side=tk.LEFT, padx=(6, 16))
symbol_var = tk.BooleanVar(value=True)
tk.Checkbutton(custom_frame, text="Include Symbols", variable=symbol_var, font=("Segoe UI", 9), bg=BG_MAIN, fg=FG_TEXT, selectcolor=BG_PANEL, activebackground=BG_MAIN, activeforeground=FG_TEXT).pack(side=tk.LEFT)

btn_frame = tk.Frame(left_panel, bg=BG_MAIN)
btn_frame.pack(pady=6)
create_btn = tk.Button(btn_frame, text="Generate", command=generate, bg=BTN_CREATE, fg="white", font=("Segoe UI", 10, "bold"), relief="flat", padx=18, pady=7, cursor="hand2")
create_btn.pack(side=tk.LEFT, padx=6)
tk.Button(btn_frame, text="Copy", command=manual_copy, bg=BTN_COPY, fg="white", font=("Segoe UI", 10, "bold"), relief="flat", padx=18, pady=7, cursor="hand2").pack(side=tk.LEFT, padx=6)

result_text = tk.Text(left_panel, width=48, height=3, font=("Consolas", 11, "bold"), wrap="char", bg=BG_PANEL, fg="#38BDF8", relief="flat", padx=8, pady=8, state="disabled")
result_text.tag_configure("center", justify="center")
result_text.pack(pady=10)
status_label = tk.Label(left_panel, text="", font=("Segoe UI", 9), bg=BG_MAIN, fg=FG_TEXT)
status_label.pack(pady=(0, 8))

hist_header = tk.Frame(left_panel, bg=BG_MAIN)
hist_header.pack(fill="x", padx=25, pady=(6, 4))
tk.Label(hist_header, text="History (Max 50)", font=("Segoe UI", 9, "bold"), bg=BG_MAIN, fg="#9CA3AF").pack(side=tk.LEFT)
lock_btn = tk.Button(hist_header, text="🔑 Set Pass", command=toggle_lock, bg="#2563EB", fg="white", font=("Segoe UI", 8, "bold"), relief="flat", padx=9, pady=2, cursor="hand2")
lock_btn.pack(side=tk.RIGHT)
pass_off_btn = tk.Button(hist_header, text="🗑️ Remove Pass", command=lambda: open_password_dialog("disable"), bg="#374151", fg="#F87171", font=("Segoe UI", 8, "bold"), relief="flat", padx=8, pady=2, cursor="hand2")
pass_chg_btn = tk.Button(hist_header, text="🔄 Change Pass", command=lambda: open_password_dialog("change"), bg="#374151", fg="#38BDF8", font=("Segoe UI", 8, "bold"), relief="flat", padx=8, pady=2, cursor="hand2")

history_listbox = tk.Listbox(left_panel, width=60, height=7, font=("Consolas", 9), bg=BG_PANEL, fg=FG_TEXT, selectbackground=BTN_CREATE, relief="flat", highlightthickness=0)
history_listbox.pack(padx=25, pady=4)

hist_btn_frame = tk.Frame(left_panel, bg=BG_MAIN)
hist_btn_frame.pack(pady=6)
copy_hist_btn = tk.Button(hist_btn_frame, text="Copy Selected", command=copy_from_history, bg=BG_PANEL, fg=FG_TEXT, font=("Segoe UI", 8), relief="flat", padx=12, pady=4, cursor="hand2")
copy_hist_btn.pack(side=tk.LEFT, padx=4)
clear_hist_btn = tk.Button(hist_btn_frame, text="Clear History", command=clear_history, bg=BG_PANEL, fg="#EF4444", font=("Segoe UI", 8), relief="flat", padx=12, pady=4, cursor="hand2")
clear_hist_btn.pack(side=tk.LEFT, padx=4)
test_btn = tk.Button(hist_btn_frame, text="🧪 Threat Test: OFF", command=toggle_sim_threat, bg=BG_PANEL, fg="#9CA3AF", font=("Segoe UI", 8), relief="flat", padx=12, pady=4, cursor="hand2")
test_btn.pack(side=tk.LEFT, padx=4)

refresh_history_view()
refresh_launcher_dock()
monitor_connection()
schedule_5hour_db_update()
root.mainloop()
