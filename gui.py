import logic
import re
import tkinter as tk
from datetime import datetime
from tkinter import filedialog,  messagebox, simpledialog, ttk


PASSWORD = "abc"

def generate_key():
    name = nameEntry.get().strip()
    email = emailEntry.get().strip()
    password = passwordEntry.get().strip()

    if not name or not email:
        messagebox.showerror("Error", "Please fill name and email")
        return
    if re.fullmatch(r"^[A-Za-z0-9_]+@[A-Za-z0-9_]+\.[A-Za-z0-9_]{2,}$", email) is None:
        messagebox.showerror("Error", "Invalid Email Format")
        return

    try:
        logic.generate_key(name, email, keySize.get(), password)
        load_private_key_ring()
        load_public_key_ring()
        messagebox.showinfo("Success", "Key Generated")
    except Exception as e:
        messagebox.showerror("Error", f"Could not generate key:\n{e}")


def delete_key(isPrivate):
    if isPrivate:
        keyID = selected_pr.get()
    else:
        keyID = selected_pu.get()

    if not keyID:
        messagebox.showerror("Error", "No key selected")
        return
    if not messagebox.askyesno("Confirm", f"Delete key {keyID}?"):
        return

    logic.delete_key(keyID, isPrivate)
    load_private_key_ring()
    load_public_key_ring()
    load_key_lists()

    if isPrivate:
        selected_pr.set("")
    else:
        selected_pu.set("")


def export_pu(from_private_ring):
    if from_private_ring:
        keyId = selected_pr.get()
    else:
        keyId = selected_pu.get()
    if not keyId:
        messagebox.showerror("Error", "No key selected")
        return

    destination = filedialog.asksaveasfilename(
        title="Export Public Key",
        defaultextension=".pem",
        filetypes=[("PEM files", "*.pem"), ("All Files", "*.*")]
    )
    if not destination:
        return

    status, result = logic.export_pu(keyId, destination, from_private_ring)
    if status:
        messagebox.showinfo("Success", "Public Key Exported")
    else:
        messagebox.showerror("Error", f"Could not export public key:\n{result}")


def export_key_pair():
    keyId = selected_pr.get()
    if not keyId:
        messagebox.showerror("Error", "No key selected")
        return

    destination = filedialog.asksaveasfilename(
        title="Export Key Pair",
        defaultextension=".pem",
        filetypes=[("PEM files", "*.pem"), ("All Files", "*.*")]
    )
    if not destination:
        return

    password = simpledialog.askstring(
        "Privae Key Password",
        f"Enter password for key {keyId}",
        show="*"
    )
    if password is None:
        return

    status, result = logic.export_key_pair(keyId, password, destination)
    if status:
        messagebox.showinfo("Success", "Key Pair Exported")
    else:
        messagebox.showerror("Error", f"Could not export key pair:\n{result}")


def import_key():
    name = importNameEntry.get().strip()
    email = importEmailEntry.get().strip()
    password = importPasswordEntry.get()
    source = importSource.get()
    if not name or not email:
        messagebox.showerror("Error", "Please enter name and email")
        return
    if not source:
        messagebox.showerror("Error", "Choose a source")

    try:
        with open(source, "rb") as f:
            pem = f.read()
        error = logic.import_key(name, email, password, pem)
        if error:
            messagebox.showerror("Error", error)
            return
        load_private_key_ring()
        load_public_key_ring()
        load_key_lists()
        messagebox.showinfo("Success", "Key Imported")
    except Exception as e:
        messagebox.showerror("Error", f"Error during key importing:\n{e}")


def choose_pgp_file(file, save):
    if save:
        filename = filedialog.asksaveasfilename(
            title="Message",
            defaultextension=".pgp",
            filetypes=[("PGP File", "*.pgp"), ("All Files", "*.*")]
        )
    else:
        filename = filedialog.askopenfilename(
            title="Message",
            defaultextension=".pgp",
            filetypes=[("PGP File", "*.pgp"), ("All Files", "*.*")]
        )
    if filename:
        file.delete(0, tk.END)
        file.insert(0, filename)


def choose_txt_file(file):
    filename = filedialog.asksaveasfilename(
        title="Save Message",
        defaultextension=".txt",
        filetypes=[("Text File", "*.txt"), ("All Files", "*.*")]
    )
    if filename:
        file.delete(0, tk.END)
        file.insert(0, filename)


def choose_pem_file(file):
    filename = filedialog.askopenfilename(
        title="Import Key",
        defaultextension=".pem",
        filetypes=[("PEM File", "*.pem"), ("All Files", "*.*")]
    )
    if filename:
        file.delete(0, tk.END)
        file.insert(0, filename)


def send_message():
    text = message.get("1.0", tk.END)
    destination = sendDestination.get()
    if not destination:
        messagebox.showerror("Error", "Choose a destination")
        return
    if signing.get() and not prList.get():
        messagebox.showerror("Error", "No available private keys")
        return
    if encryption.get() and not puList.get():
        messagebox.showerror("Error", "No available public keys")
        return

    prID = "" if not signing.get() else prList.get()[-16:]
    puID = "" if not encryption.get() else puList.get()[-16:]
    algorithm = 0 if not encryption.get() else encAlgorithm.get()

    status, result = logic.encode_message(
        destination.split('/')[-1],
        text,
        prID,
        keyPassword.get(),
        puID,
        algorithm,
        compression.get(),
        radix64.get()
    )
    if not status:
        messagebox.showerror("Error", result)
        return

    flags = f"{int(signing.get())}{algorithm}{int(compression.get())}{int(radix64.get())}\n".encode("utf-8")
    try:
        with open(destination, "wb") as f:
            f.write(flags + result)
        messagebox.showinfo("Success", "Message sent successfully.")
    except Exception as e:
        messagebox.showerror("Error", f"Could not send message:\n{e}")


def receive_message():
    source = receiveSource.get()
    if not source:
        messagebox.showerror("Error", "Choose a source")
        return

    try:
        with open(source, "rb") as f:
            data = f.read()
            status, result = logic.decode_message_1(data)
            if not status:
                messagebox.showerror("Error", result)
                return

            ciphertext, flags, keyId, password = result[0], result[1], result[2], None
            if keyId:
                userId = logic.get_pr_info(keyId)
                if userId is None:
                    messagebox.showerror("Error", f"Key {keyId} not found")
                    return

                password = simpledialog.askstring(
                    "Private Key Password",
                    f"Enter password for private key {userId}: {keyId}",
                    show="*"
                )
                if password is None:
                    return

            status, result = logic.decode_message_2(ciphertext, flags, keyId, password)
            if status:
                plaintext, valid, keyId = result[0], result[1], result[2]
                receivedMessage.config(state="normal")
                receivedMessage.delete("1.0", tk.END)
                receivedMessage.insert("1.0", plaintext)
                receivedMessage.config(state="disabled")
                global receivedMessageString
                receivedMessageString = plaintext

                if valid is None:
                    messagebox.showinfo("Success", f"Message received successfully.")
                    return

                if valid:
                    userId = logic.get_pu_info(keyId)
                    if userId is None:
                        messagebox.showerror("Error", f"Key {keyId} not found")
                    else:
                        messagebox.showinfo("Success", f"Message signed by {userId} with key {keyId}.")
                else:
                    messagebox.showerror("Error", "Invalid signature.")
            else:
                messagebox.showerror("Error", result)
    except Exception as e:
        messagebox.showerror("Error", f"Could not receive message:\n{e}")


def save_message():
    destination = receiveDestination.get()
    global receivedMessageString
    if receivedMessageString is None:
        messagebox.showerror("Error", "Receive a message")
        return
    if not destination:
        messagebox.showerror("Error", "Choose a destination")
        return

    try:
        with open(destination, "w") as f:
            f.write(receivedMessageString)
            messagebox.showinfo("Success", "Message saved successfully.")
    except Exception as e:
        messagebox.showerror("Error", f"Could not save message:\n{e}")


def load_key_lists():
    pu_keys = logic.get_all_public_keys()
    pr_keys = logic.get_all_private_keys()
    puList["values"] = [f"{userID}: {keyID}" for userID, keyID, _ in pu_keys]
    prList["values"] = [f"{userID}: {keyID}" for userID, keyID, _ in pr_keys]

    if puList["values"]:
        puList.current(0)
    else:
        puList.set("")
    if prList["values"]:
        prList.current(0)
    else:
        prList.set("")


def load_private_key_ring():
    for item in prFrame.grid_slaves():
        if int(item.grid_info()["row"]) > 0:
            item.destroy()

    keys = logic.get_all_private_keys()
    for row, (userID, keyID, timestamp) in enumerate(keys, start=2):
        timestamp_str = datetime.fromtimestamp(timestamp).strftime("%Y-%m-%d %H:%M:%S")
        tk.Label(prFrame, text = userID).grid(row = row, column = 0, padx=5, sticky = "w")
        tk.Label(prFrame, text=keyID).grid(row=row, column=1, padx=5, sticky="w")
        tk.Label(prFrame, text=timestamp_str).grid(row=row, column=2, padx=5, sticky="w")
        tk.Radiobutton(prFrame, variable=selected_pr, value=keyID).grid(row=row, column=3, padx=5, sticky="w")


def load_public_key_ring():
    for item in puFrame.grid_slaves():
        if int(item.grid_info()["row"]) > 0:
            item.destroy()

    keys = logic.get_all_public_keys()
    for row, (userID, keyID, timestamp) in enumerate(keys, start=2):
        timestamp_str = datetime.fromtimestamp(timestamp).strftime("%Y-%m-%d %H:%M:%S")
        tk.Label(puFrame, text = userID).grid(row = row, column = 0, padx=5, sticky = "w")
        tk.Label(puFrame, text=keyID).grid(row=row, column=1, padx=5, sticky="w")
        tk.Label(puFrame, text=timestamp_str).grid(row=row, column=2, padx=5, sticky="w")
        tk.Radiobutton(puFrame, variable=selected_pu, value=keyID).grid(row=row, column=3, padx=5, sticky="w")


def toggle_enabled():
    if signing.get():
        prList.config(state="readonly")
        keyPassword.config(state="normal")
    else:
        prList.config(state="disabled")
        keyPassword.config(state="disabled")

    if encryption.get():
        puList.config(state="readonly")
        aesRadio.config(state="normal")
        tdesRadio.config(state="normal")
    else:
        puList.config(state="disabled")
        aesRadio.config(state="disabled")
        tdesRadio.config(state="disabled")


def go_to_messages():
    global receivedMessageString
    receivedMessageString = None
    receivedMessage.config(state="normal")
    receivedMessage.delete("1.0", tk.END)
    receivedMessage.config(state="disabled")
    load_key_lists()
    messageScreen.tkraise()


def switch_user():
    logic.switch_user()
    titleText.set(f"PGP Simulation (User {logic.user})")
    # Entries
    nameEntry.delete(0, tk.END)
    emailEntry.delete(0, tk.END)
    passwordEntry.delete(0, tk.END)
    importNameEntry.delete(0, tk.END)
    importEmailEntry.delete(0, tk.END)
    importPasswordEntry.delete(0, tk.END)
    importSource.delete(0, tk.END)
    keyPassword.delete(0, tk.END)
    sendDestination.delete(0, tk.END)
    receiveSource.delete(0, tk.END)
    receiveDestination.delete(0, tk.END)
    # Message text boxes
    message.delete("1.0", tk.END)
    receivedMessage.config(state="normal")
    receivedMessage.delete("1.0", tk.END)
    receivedMessage.config(state="disabled")
    # Checkboxes
    encryption.set(False)
    signing.set(False)
    compression.set(False)
    radix64.set(False)
    # Radio buttons
    encAlgorithm.set(1)
    keySize.set(1024)
    # Comboboxes
    puList.set("")
    prList.set("")
    puList["values"] = ()
    prList["values"] = ()
    # Selected keys
    selected_pr.set("")
    selected_pu.set("")
    # Reload user-specific data
    load_private_key_ring()
    load_public_key_ring()
    load_key_lists()
    toggle_enabled()


# SCREENS
# ___________________________________________________________
logic.init_db()
root = tk.Tk()
root.title("PGP")
root.geometry("800x550")
container = tk.Frame(root)
container.pack(fill="both", expand=True)

homeScreen = tk.Frame(container)
keyScreen = tk.Frame(container)
messageScreen = tk.Frame(container)

for screen in (homeScreen, keyScreen, messageScreen):
    screen.grid(row=0, column=0, sticky="nsew")

# HOME SCREEN
# ___________________________________________________________
titleText = tk.StringVar(value=f"PGP Simulation (User {logic.user})")
tk.Label(homeScreen, textvariable=titleText, font=("Arial", 16)).grid(row=0, column=0, columnspan=3, padx=5)
tk.Button(homeScreen, text="Keys", command=lambda: keyScreen.tkraise()).grid(row=1, column=0, padx=5, sticky="w")
tk.Button(homeScreen, text="Messages", command=go_to_messages).grid(row=1, column=1, sticky="w")
tk.Button(homeScreen, text="Switch User", command=switch_user).grid(row=1, column=2, sticky="w")

# KEY SCREEN
# ___________________________________________________________
keyCanvas = tk.Canvas(keyScreen)
keyScrollbar = tk.Scrollbar(keyScreen, orient="vertical", command=keyCanvas.yview)
scrollKeyFrame = tk.Frame(keyCanvas)
scrollKeyFrame.bind("<Configure>", lambda e: keyCanvas.configure(scrollregion=keyCanvas.bbox("all")))
keyCanvas.create_window((0, 0), window=scrollKeyFrame, anchor="nw")
keyCanvas.configure(yscrollcommand=keyScrollbar.set)
keyCanvas.pack(side="left", fill="both", expand=True)
keyScrollbar.pack(side="right", fill="y")

tk.Label(scrollKeyFrame, text="Key Management", font=("Arial", 16)).grid(row=0, column=0, padx=5, sticky="w")
tk.Button(scrollKeyFrame, text="Back", command=lambda: homeScreen.tkraise()).grid(row=1, column=0, padx=5, sticky="w")

# KEY GENERATION
keyGenFrame = tk.LabelFrame(scrollKeyFrame, text="Key Generation", padx=5, pady=5)
keyGenFrame.grid(row=2, column=0, padx=5, pady=10, sticky="nsw")
# Name
tk.Label(keyGenFrame, text="Name:").grid(row=0, column=0, padx=5, sticky="w")
nameEntry = tk.Entry(keyGenFrame, width=30)
nameEntry.grid(row=0, column=1, padx=5, pady=5, sticky="w")
# Email
tk.Label(keyGenFrame, text="Email:").grid(row=1, column=0, padx=5, sticky="w")
emailEntry = tk.Entry(keyGenFrame, width=30)
emailEntry.grid(row=1, column=1, padx=5, pady=5, sticky="w")
# Key Size
tk.Label(keyGenFrame, text="Key Size:").grid(row=2, column=0, padx=5, sticky="w")
keySize = tk.IntVar(value=1024)
tk.Radiobutton(keyGenFrame, text="1024 bits", variable=keySize, value=1024).grid(row=2, column=1, padx=5, sticky="w")
tk.Radiobutton(keyGenFrame, text="2048 bits", variable=keySize, value=2048).grid(row=3, column=1, padx=5, sticky="w")
# Password
tk.Label(keyGenFrame, text="Password:").grid(row=4, column=0, padx=5, sticky="w")
passwordEntry = tk.Entry(keyGenFrame, width=30, show="*")
passwordEntry.grid(row=4, column=1, padx=5, pady=5, sticky="w")
# Generate
tk.Button(
    keyGenFrame,
    text="Generate Key",
    command=generate_key
).grid(row=5, column=0, columnspan=2, padx=5, pady=5)

# KEY IMPORTING
importKeyFrame = tk.LabelFrame(scrollKeyFrame, text="Key Importing", padx=5, pady=5)
importKeyFrame.grid(row=2, column=1, padx=5, pady=10, sticky="nsw")
# Name
tk.Label(importKeyFrame, text="Name:").grid(row=0, column=0, padx=5, sticky="w")
importNameEntry = tk.Entry(importKeyFrame, width=30)
importNameEntry.grid(row=0, column=1, columnspan=2, padx=5, pady=5, sticky="w")
# Email
tk.Label(importKeyFrame, text="Email:").grid(row=1, column=0, padx=5, sticky="w")
importEmailEntry = tk.Entry(importKeyFrame, width=30)
importEmailEntry.grid(row=1, column=1, columnspan=2, padx=5, pady=5, sticky="w")
# Password
tk.Label(importKeyFrame, text="Password:").grid(row=2, column=0, padx=5, sticky="w")
importPasswordEntry = tk.Entry(importKeyFrame, width=30, show="*")
importPasswordEntry.grid(row=2, column=1, columnspan=2, padx=5, pady=5, sticky="w")
# Source
tk.Label(importKeyFrame, text="Source:").grid(row=3, column=0, padx=5, sticky="w")
importSource = tk.Entry(importKeyFrame, width=30)
importSource.grid(row=4, column=0, columnspan=2, padx=5, sticky="w")
tk.Button(
    importKeyFrame,
    text="Browse...",
    command=lambda: choose_pem_file(importSource)
).grid(row=4, column=2, padx=5, sticky="w")
# Import
tk.Button(
    importKeyFrame,
    text="Import Key",
    command=import_key
).grid(row=5, column=0, columnspan=3, padx=5, pady=5)

# PRIVATE KEY RING
prFrame = tk.LabelFrame(scrollKeyFrame, text="Private Key Ring", padx=5, pady=5)
prFrame.grid(row=3, column=0, columnspan=2, padx=5, pady=10, sticky="nsew")
# Buttons
tk.Button(prFrame, text="Delete", command=lambda: delete_key(True)).grid(row=0, column=0, padx=5, pady=5)
tk.Button(prFrame, text="Export Public", command=lambda: export_pu(True)).grid(row=0, column=1, padx=5, pady=5)
tk.Button(prFrame, text="Export Pair", command=export_key_pair).grid(row=0, column=2, padx=5, pady=5)
# Header
tk.Label(prFrame, text="UserID", font=("Arial", 10, "bold")).grid(row=1, column=0, padx=5, sticky="w")
tk.Label(prFrame, text="KeyID", font=("Arial", 10, "bold")).grid(row=1, column=1, padx=5, sticky="w")
tk.Label(prFrame, text="Timestamp", font=("Arial", 10, "bold")).grid(row=1, column=2, padx=5, sticky="w")
# Table
selected_pr = tk.StringVar()
load_private_key_ring()

# PUBLIC KEY RING
puFrame = tk.LabelFrame(scrollKeyFrame, text="Public Key Ring", padx=5, pady=5)
puFrame.grid(row=4, column=0, columnspan=2, padx=5, pady=10, sticky="nsew")
# Buttons
tk.Button(puFrame, text="Delete", command=lambda: delete_key(False)).grid(row=0, column=0, padx=5, pady=5)
tk.Button(puFrame, text="Export Public", command=lambda: export_pu(False)).grid(row=0, column=1, padx=5, pady=5)
# Header
tk.Label(puFrame, text="UserID", font=("Arial", 10, "bold")).grid(row=1, column=0, padx=5, sticky="w")
tk.Label(puFrame, text="KeyID", font=("Arial", 10, "bold")).grid(row=1, column=1, padx=5, sticky="w")
tk.Label(puFrame, text="Timestamp", font=("Arial", 10, "bold")).grid(row=1, column=2, padx=5, sticky="w")
# Table
selected_pu = tk.StringVar()
load_public_key_ring()

# MESSAGE SCREEN
# ___________________________________________________________
tk.Label(messageScreen, text="Messages", font=("Arial", 16)).grid(row=0, column=0, padx=5, sticky="w")
tk.Button(messageScreen, text="Back", command=lambda: homeScreen.tkraise()).grid(row=1, column=0, padx=5, sticky="w")

# SEND MESSAGE
sendFrame = tk.LabelFrame(messageScreen, text="Send Message", padx=5, pady=5)
sendFrame.grid(row=2, column=0, padx=5, pady=10, sticky="nsew")
# Message
tk.Label(sendFrame, text="Message:").grid(row=0, column=0, padx=5, pady=5, sticky="w")
message = tk.Text(sendFrame, width=45, height=6)
message.grid(row=1, column=0, columnspan=4, padx=5, sticky="w")
# Services
signing = tk.BooleanVar(value=False)
encryption = tk.BooleanVar(value=False)
compression = tk.BooleanVar(value=False)
radix64 = tk.BooleanVar(value=False)
tk.Checkbutton(sendFrame, text="Signing", variable=signing, command=toggle_enabled).grid(row=2, column=0, padx=5, sticky="w")
tk.Checkbutton(sendFrame, text="Encryption", variable=encryption, command=toggle_enabled).grid(row=2, column=1, padx=5, sticky="w")
tk.Checkbutton(sendFrame, text="Compression", variable=compression).grid(row=2, column=2, padx=5, sticky="w")
tk.Checkbutton(sendFrame, text="Radix-64", variable=radix64).grid(row=2, column=3, padx=5, sticky="w")
# PR list
tk.Label(sendFrame, text="Private Key:").grid(row=3, column=0, padx=5, sticky="w")
prList = ttk.Combobox(sendFrame, width=50, state="disabled")
prList.grid(row=4, column=0, columnspan=4, padx=5, sticky="w")
# PR Password
tk.Label(sendFrame, text="Private Key Password:").grid(row=5, column=0, columnspan=2, padx=5, sticky="w")
keyPassword = tk.Entry(sendFrame, width=30, show="*", state="disabled")
keyPassword.grid(row=6, column=0, columnspan=4, padx=5, sticky="w")
# PU list
tk.Label(sendFrame, text="Public Key:").grid(row=7, column=0, columnspan=2, padx=5, sticky="w")
puList = ttk.Combobox(sendFrame, width=50, state="disabled")
puList.grid(row=8, column=0, columnspan=4, padx=5, sticky="w")
# Encryption Algorithm
tk.Label(sendFrame, text="Encryption Algorithm:").grid(row=9, column=0, columnspan=2, padx=5, sticky="w")
encAlgorithm = tk.IntVar(value=1)
aesRadio = tk.Radiobutton(sendFrame, text="AES128", variable=encAlgorithm, value=1, state="disabled")
aesRadio.grid(row=10, column=0, padx=5, sticky="w")
tdesRadio = tk.Radiobutton(sendFrame, text="TripleDES", variable=encAlgorithm, value=2, state="disabled")
tdesRadio.grid(row=10, column=1, padx=5, sticky="w")
# Destination
tk.Label(sendFrame, text="Destination:").grid(row=11, column=0, padx=5, sticky="w")
sendDestination = tk.Entry(sendFrame, width=45)
sendDestination.grid(row=12, column=0, columnspan=3, padx=5, sticky="w")
tk.Button(
    sendFrame,
    text="Browse...",
    command=lambda: choose_pgp_file(sendDestination, True)
).grid(row=12, column=3, padx=5, sticky="w")
# Send
tk.Button(
    sendFrame,
    text="Send Message",
    command=send_message
).grid(row=13, column=0, columnspan=4, padx=5, pady=5)

# RECEIVE MESSAGE
receiveFrame = tk.LabelFrame(messageScreen, text="Receive Message", padx=5, pady=5)
receiveFrame.grid(row=2, column=1, padx=5, pady=10, sticky="nsew")
# Source
tk.Label(receiveFrame, text="Source:").grid(row=0, column=0, padx=5, sticky="w")
receiveSource = tk.Entry(receiveFrame, width=45)
receiveSource.grid(row=1, column=0, columnspan=3, padx=5, sticky="w")
tk.Button(
    receiveFrame,
    text="Browse...",
    command=lambda: choose_pgp_file(receiveSource, False)
).grid(row=1, column=3, padx=5, sticky="w")
# Receive
tk.Button(
    receiveFrame,
    text="Receive Message",
    command=receive_message
).grid(row=2, column=0, columnspan=4, padx=5, pady=5)
# Message
tk.Label(receiveFrame, text="Message:").grid(row=3, column=0, padx=5, pady=5, sticky="w")
receivedMessage = tk.Text(receiveFrame, width=45, height=6)
receivedMessage.configure(state="disabled", bg="white", fg="black")
receivedMessage.grid(row=4, column=0, columnspan=4, padx=5, pady=(0, 20), sticky="w")
receivedMessageString = None
# Destination
tk.Label(receiveFrame, text="Destination:").grid(row=5, column=0, padx=5, sticky="w")
receiveDestination = tk.Entry(receiveFrame, width=45)
receiveDestination.grid(row=6, column=0, columnspan=3, padx=5, sticky="w")
tk.Button(
    receiveFrame,
    text="Browse...",
    command=lambda: choose_txt_file(receiveDestination)
).grid(row=6, column=3, padx=5, sticky="w")
# Save
tk.Button(
    receiveFrame,
    text="Save Message",
    command=save_message
).grid(row=7, column=0, columnspan=4, padx=5, pady=5)

# ___________________________________________________________
homeScreen.tkraise()
root.mainloop()
