# Password App v1.1

[Japanese / 日本語の説明はこちら](#japanese)

A simple, lightweight, and secure password generator & manager built with Python for Windows 10/11 (both Desktop PCs and Laptops).
Built and tested directly on a standard laptop, it is designed to run smoothly on any machine—even without administrator privileges. Because it is distributed as raw Python source code (`.pyw`), you can inspect every line of code yourself for complete peace of mind.

## Features
- **Lightweight & Laptop-Tested**: Developed and verified on a laptop, ensuring fast, low-resource performance on both desktop PCs and laptops.
- **No Admin Rights Required**: Runs smoothly even on restricted Windows accounts without administrator privileges.
- **Offline Support & Auto-Update (Every 5 Hours)**: Works seamlessly offline using local cached data (`offline_pwned_cache.json` / `breached_companies.json`), and automatically checks for updates every 5 hours when online.
- **Safe Breach Check (k-Anonymity)**: Integrates with the [Have I Been Pwned (HIBP)](https://haveibeenpwned.com "Have I Been Pwned") Pwned Passwords API using the k-Anonymity model—only the first 5 characters of a SHA-1 hash are sent, meaning your actual password is never transmitted over the internet.
- **Breached Companies & Services Tracker**: Includes a built-in database/feature (`breached_companies.json`) to check and stay aware of companies and services that have experienced data breaches in the past.
- **Local Vault & Easy Reset**: All saved data is stored locally in `%AppData%\PasswordGeneratorApp`, allowing you to completely erase or reset your data anytime by simply deleting that folder.
- **4,000-Digit Offline Recovery Key System**: Uses an ultra-strong **4,000-digit numeric key code** (`KeyCode.txt`) that works completely offline. You can store it anywhere (such as a USB flash drive) and select its folder directly from the app whenever you need to authenticate or reset your password.
- **Transparent Source Code**: Written in Python (`.pyw`) so anyone can verify its safety.
- **Bilingual Support**: Includes both English and Japanese versions *(English version coming soon)*.

## Supported OS & Hardware
- Windows 10 / Windows 11 (Desktop PCs & Laptops / Works without Administrator privileges)

## How to Download & Use
1. **Download as ZIP**: Download the ZIP archive from this repository (or click the green **`<> Code`** button at the top and select **`Download ZIP`**), then extract all files.
2. **Install Python 3** (if not already installed): You can use the included `PythonDownload.bat` or download it from the [official Python website](https://python.org "Python.org"). *(No admin rights are needed if you install Python for the current user only, and be sure to check "Add Python to PATH".)*
3. **Launch the App**: Double-click the `.pyw` file inside the extracted folder.
4. **Important Security Tip & Notes (Recovery Key)**:
   - For maximum security, **do not keep the 4,000-digit recovery key file (`KeyCode.txt`) inside the app folder** during daily use. Move it to an external USB drive or another secure folder. Since the recovery system works offline and lets you select any folder, you can simply plug in your USB drive and select the folder directly when resetting your password.
   - **Do NOT edit the numbers inside `KeyCode.txt`**: Modifying or altering any digits inside the file will cause authentication to fail. Please also note that depending on the hash function or system environment, authentication may not work properly in certain cases.
5. **Data Storage & Deletion**: Your data is saved in `C:\Users\<YourUsername>\AppData\Roaming\PasswordGeneratorApp` (accessible via `%AppData%\PasswordGeneratorApp`). If you want to completely delete your data or reset the app, simply delete the files or the entire `PasswordGeneratorApp` folder.

## Terms of Use & Disclaimer
- **Strictly No Misuse**: This software is intended strictly for personal password management. Any malicious use, unauthorized access, or illegal activity using this software or its recovery system is strictly prohibited.
- **Disclaimer**: The developer assumes no responsibility for any data loss, security breaches, authentication issues, or damages resulting from the use of this software. Please make regular backups of your data.

---

## Japanese

Windows 10 / 11（デスクトップPC・ノートPC両対応）向けにPythonで作成した、軽量で安全なパスワード生成・管理アプリです。
**開発者自身がノートパソコン上で開発・動作確認を行っている**ため、持ち運び用のノートPCでも軽快にサクサク動作します。また、**管理者権限（Administrator）がないパソコンでも使える**ため、制限付きアカウントや学校・職場の端末などでも手軽にご利用いただけます。中身（ソースコード）が誰でも確認できるPython形式（`.pyw`）のまま公開しているため、通信処理やデータ保存の仕組みもすべて透明で安心です。

### 特徴
- **ノートPCで開発＆動作確認済み**: ノートパソコン環境で実際に開発・テストされた軽量設計のため、デスクトップPCはもちろん、ノートPCでも低負荷で快適に動作します。
- **管理者権限なしで動作**: 管理者パスワードが不要なユーザー権限のみの環境でも問題なく動きます。
- **オフライン対応＆5時間ごとの自動更新機能**: ローカルキャッシュ機能によりインターネットに繋がっていないオフライン環境でも快適に使え、オンライン時には5時間ごとに自動でデータ更新を行います。
- **匿名のパスワード漏洩チェック機能（k-匿名性モデル）**: [Have I Been Pwned (HIBP)](https://haveibeenpwned.com "Have I Been Pwned") のAPIを利用し、パスワードのハッシュ値（SHA-1）の先頭5文字のみを送信して過去の情報漏洩履歴と照合します。**パスワード本体が外部に送信されることは一切ありません**。
- **漏洩した会社・サービスの確認システム**: 過去に情報漏洩が発生した企業・サービスのデータ（`breached_companies.json`）をアプリ内で参照・確認できる機能を搭載しており、利用中のサービスの安全性把握やパスワード変更の目安に役立ちます。
- **AppDataへの保存＆手動での完全消去が可能**: データは `AppData\Roaming\PasswordGeneratorApp` フォルダにまとめて保存されるため、不要になった際は該当フォルダを削除するだけで簡単にデータを完全消去・初期化できます。
- **4,000桁の数字による緊急用再設定キーコードシステム（オフライン対応）**: **4,000桁の数字**で構成された強力な再設定キーコード（`KeyCode.txt`）を採用しており、オフライン環境でも認証可能です。アプリ内のフォルダ選択機能から参照できる場所であれば、USBメモリや別ドライブなど**どこに保存してあってもそのまま認証**できます。
- **ソースコード公開**: 中身を確認できるPythonスクリプト形式で配布しています。
- **日英2言語対応**: 日本語版と英語版の両方を展開（※英語版は順次追加予定）。

### 動作環境
- Windows 10 / Windows 11（デスクトップPC・ノートPC両対応／管理者権限なしでも動作可能）

### ダウンロードと使い方
1. **ZIPファイルでダウンロード**: このリポジトリ内のZIPファイル（またはページ上部にある緑色の **`<> Code`** ボタンから **`Download ZIP`**）をダウンロードし、必ず**すべて展開（解凍）**してください。
2. **Python 3 のインストール**: パソコンにPythonが入っていない場合は、同梱の `PythonDownload.bat` を実行するか、[Python公式サイト](https://python.org "Python.org") からインストールしてください。（※管理者権限がない場合は、インストール時に「Install Now」ではなく現在のユーザーのみにインストールする設定を選び、「Add Python to PATH」にチェックを入れてください）
3. **アプリの起動**: 展開したフォルダ内にある `.pyw` ファイルをダブルクリックするとアプリが起動します。
4. **再設定キーコードに関する重要なお知らせ**:
   - **保管方法**: 普段使いする際は、**4,000桁の再設定用キーコード（`KeyCode.txt`）をアプリと同じフォルダに入れっぱなしにせず、USBメモリなどの外部メディアに退避させて厳重に保管**してください。フォルダ選択で探せる場所ならどこでも認証できるため、再設定が必要なときだけUSBメモリを接続して該当フォルダを指定するだけで安全に認証できます。
   - **編集禁止・ハッシュ関数について**: **キーコードファイル内の数字を変更・編集すると認証できなくなります**ので、中身は絶対に書き換えないでください。また、環境や使用されるハッシュ関数によっては認証できない可能性がありますので、あらかじめご了承のうえご利用ください。
5. **データの保存場所と消去方法**: データは `%AppData%\PasswordGeneratorApp`（`AppData\Roaming\PasswordGeneratorApp`）に保存されます。データを完全に消去したい場合や初期化したい場合は、このフォルダ内のファイル（またはフォルダごと）を削除してください。

### 利用規約・免責事項
- **悪用厳禁**: 本ソフトウェアは個人のパスワード管理を目的として作成されています。不正アクセスや他人の情報の搾取など、悪意のある目的や違法行為への使用は固く禁じます。
- **免責事項**: 本ソフトウェアの使用（再設定キーコードの管理不備・編集、ハッシュ関数の仕様による認証不可、データ消去操作を含む）によって生じたデータの消失や損害等について、開発者は一切の責任を負いかねます。大切なデータは定期的にバックアップを取ることをおすすめします。
