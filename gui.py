import secrets
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from tkinter.scrolledtext import ScrolledText

from grain import Grain128AEADv2
from key_management import (
    wrap_key,
    unwrap_key,
    save_key_file,
    load_key_file,
    ad_to_bytes,
    generate_secret_key
)
from File_manager import (
    save_encrypted_file,
    load_encrypted_file,
    save_decrypted_file
)


# Convert UTF-8 text to hexadecimal for Grain processing.
def text_to_hex(text):
    return text.encode("utf-8").hex()


# Convert recovered hexadecimal data back to readable UTF-8 text.
def hex_to_text(hex_string):
    try:
        return bytes.fromhex(hex_string).decode("utf-8")
    except Exception:
        return "[Cannot decode as UTF-8 text]"


# Validate hexadecimal format and, when required, its exact length.
def check_hex(value, length=None, name="Value"):
    value = value.strip()

    if length is not None and len(value) != length:
        raise ValueError(f"{name} must be {length} hex characters.")

    try:
        bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError(f"{name} contains invalid hex characters.") from exc

    return value


class KeyLoadPopup(tk.Toplevel):
    """Collect the password and associated data required to unwrap a .key file."""
    def __init__(self, parent):
        super().__init__(parent)

        self.title("Load .key File Authentication")
        self.geometry("420x240")
        self.resizable(False, False)
        self.result = None
        self.grab_set()

        frame = ttk.Frame(self, padding=16)
        frame.pack(fill="both", expand=True)

        ttk.Label(
            frame,
            text="Enter Password and Associated Data",
            font=("Segoe UI", 12, "bold")
        ).pack(anchor="w", pady=(0, 10))

        ttk.Label(frame, text="Password:").pack(anchor="w")
        self.password_entry = ttk.Entry(frame, show="*")
        self.password_entry.pack(fill="x", pady=(2, 8))

        ttk.Label(frame, text="Associated Data (AD):").pack(anchor="w")
        self.ad_entry = ttk.Entry(frame)
        self.ad_entry.pack(fill="x", pady=(2, 8))

        self.ad_mode = tk.StringVar(value="text")

        mode_frame = ttk.Frame(frame)
        mode_frame.pack(anchor="w", pady=(0, 12))

        ttk.Radiobutton(
            mode_frame,
            text="Text AD",
            variable=self.ad_mode,
            value="text"
        ).pack(side="left", padx=(0, 12))

        ttk.Radiobutton(
            mode_frame,
            text="Hex AD",
            variable=self.ad_mode,
            value="hex"
        ).pack(side="left")

        button_frame = ttk.Frame(frame)
        button_frame.pack(fill="x")

        ttk.Button(button_frame, text="Cancel", command=self.cancel).pack(side="right", padx=5)
        ttk.Button(button_frame, text="OK", command=self.ok).pack(side="right")

        self.password_entry.focus()
        self.wait_window()

    def ok(self):
        password = self.password_entry.get()
        ad = self.ad_entry.get()
        mode = self.ad_mode.get()

        if not password:
            messagebox.showerror("Missing Password", "Password cannot be empty.")
            return

        self.result = {
            "password": password,
            "ad": ad,
            "mode": mode
        }

        self.destroy()

    def cancel(self):
        self.result = None
        self.destroy()


class GrainGUI:
    """Main graphical interface for key management, encryption, and decryption."""
    def __init__(self, root):
        self.root = root
        self.root.title("Grain-128AEADv2 Software Suite")
        self.root.geometry("1260x730")
        self.root.minsize(1120, 650)

        self.current_iv = ""
        self.current_ciphertext = ""
        self.current_plaintext_hex = ""
        self.current_plaintext_text = ""

        self.setup_style()
        self.build_gui()

    # Configure the visual theme used across the application.
    def setup_style(self):
        self.root.configure(bg="#eadfbf")

        style = ttk.Style()
        style.theme_use("clam")

        style.configure(
            "Title.TLabel",
            background="#1f2937",
            foreground="white",
            font=("Segoe UI", 18, "bold"),
            padding=10
        )

        style.configure(
            "Panel.TLabelframe",
            background="#eadfbf",
            foreground="#111827",
            font=("Segoe UI", 10, "bold")
        )

        style.configure(
            "Panel.TLabelframe.Label",
            background="#1f2937",
            foreground="white",
            font=("Segoe UI", 10, "bold")
        )

        style.configure("TFrame", background="#eadfbf")
        style.configure("TLabel", background="#eadfbf", font=("Segoe UI", 9))
        style.configure("TRadiobutton", background="#eadfbf", font=("Segoe UI", 9))

        style.configure(
            "Blue.TButton",
            background="#007c91",
            foreground="white",
            font=("Segoe UI", 9, "bold"),
            padding=5
        )

        style.configure(
            "Green.TButton",
            background="#059669",
            foreground="white",
            font=("Segoe UI", 9, "bold"),
            padding=5
        )

        style.configure(
            "Red.TButton",
            background="#dc2626",
            foreground="white",
            font=("Segoe UI", 9, "bold"),
            padding=5
        )

        style.configure(
            "Reset.TButton",
            background="#991b1b",
            foreground="white",
            font=("Segoe UI", 10, "bold"),
            padding=6
        )

    # Build the main two-column interface and its major sections.
    def build_gui(self):
        ttk.Label(
            self.root,
            text="GRAIN-128AEADv2 Software Suite",
            style="Title.TLabel",
            anchor="center"
        ).pack(fill="x")

        top_bar = ttk.Frame(self.root)
        top_bar.pack(fill="x", padx=8, pady=(6, 2))

        ttk.Button(
            top_bar,
            text="CLEAR / RESET ALL",
            style="Reset.TButton",
            command=self.reset_all
        ).pack(side="right")

        main = ttk.Frame(self.root)
        main.pack(fill="both", expand=True, padx=8, pady=6)

        main.columnconfigure(0, weight=1)
        main.columnconfigure(1, weight=3)
        main.rowconfigure(0, weight=1)

        left = ttk.Frame(main)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 6))

        right = ttk.Frame(main)
        right.grid(row=0, column=1, sticky="nsew", padx=(6, 0))

        left.columnconfigure(0, weight=1)
        right.columnconfigure(0, weight=1)

        self.key_section(left)
        self.iv_section(left)
        self.state_section(left)

        self.workflow_section(right)
        self.output_section(right)

    def key_section(self, parent):
        frame = ttk.LabelFrame(
            parent,
            text="1  KEY MANAGEMENT (128-bit Secret Key, KGrain)",
            style="Panel.TLabelframe",
            padding=8
        )
        frame.grid(row=0, column=0, sticky="ew", pady=(0, 6))
        frame.columnconfigure(0, weight=1)
        frame.columnconfigure(1, weight=1)

        # A. Secret key input used for encryption and decryption.
        ttk.Label(
            frame,
            text="A. Secret Key for Encryption / Decryption",
            font=("Segoe UI", 9, "bold")
        ).grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 4))

        ttk.Label(frame, text="Hex Key Input (KGrain)").grid(
            row=1,
            column=0,
            columnspan=2,
            sticky="w"
        )

        self.key_entry = ttk.Entry(frame, font=("Consolas", 9))
        self.key_entry.grid(row=2, column=0, sticky="ew", padx=(0, 6), pady=(2, 6))

        ttk.Button(
            frame,
            text="GENERATE KEY",
            style="Blue.TButton",
            command=self.generate_key
        ).grid(row=2, column=1, sticky="ew", pady=(2, 6))

        # Visually separate direct key use from key wrapping and storage.
        separator = ttk.Separator(frame, orient="horizontal")
        separator.grid(row=3, column=0, columnspan=2, sticky="ew", pady=8)

        # B. Password-based key wrapping and storage controls.
        ttk.Label(
            frame,
            text="B. Key Wrapping & Storage",
            font=("Segoe UI", 9, "bold")
        ).grid(row=4, column=0, columnspan=2, sticky="w", pady=(0, 4))

        ttk.Label(frame, text="Password for Wrapping").grid(
            row=5,
            column=0,
            sticky="w"
        )

        ttk.Label(frame, text="Associated Data (AD)").grid(
            row=5,
            column=1,
            sticky="w"
        )

        self.password_entry = ttk.Entry(frame, show="*")
        self.password_entry.grid(row=6, column=0, sticky="ew", padx=(0, 6), pady=(2, 4))

        self.ad_entry = ttk.Entry(frame)
        self.ad_entry.grid(row=6, column=1, sticky="ew", pady=(2, 4))

        self.ad_mode = tk.StringVar(value="text")

        mode_frame = ttk.Frame(frame)
        mode_frame.grid(row=7, column=1, sticky="w", pady=(0, 6))

        ttk.Radiobutton(
            mode_frame,
            text="HEX",
            variable=self.ad_mode,
            value="hex"
        ).pack(side="left")

        ttk.Radiobutton(
            mode_frame,
            text="Text",
            variable=self.ad_mode,
            value="text"
        ).pack(side="left", padx=6)

        ttk.Button(
            frame,
            text="WRAP & SAVE .KEY FILE",
            style="Blue.TButton",
            command=self.wrap_save_key
        ).grid(row=8, column=0, sticky="ew", padx=(0, 4), pady=(4, 0))

        ttk.Button(
            frame,
            text="LOAD .KEY FILE",
            style="Blue.TButton",
            command=self.load_unwrap_key
        ).grid(row=8, column=1, sticky="ew", padx=(4, 0), pady=(4, 0))

    def iv_section(self, parent):
        frame = ttk.LabelFrame(
            parent,
            text="2  NONCE / IV MANAGEMENT (96-bit, VGrain)",
            style="Panel.TLabelframe",
            padding=8
        )
        frame.grid(row=1, column=0, sticky="ew", pady=(0, 6))
        frame.columnconfigure(0, weight=1)

        ttk.Label(frame, text="Hex Nonce Input (VGrain)").grid(row=0, column=0, sticky="w")

        row = ttk.Frame(frame)
        row.grid(row=1, column=0, sticky="ew")
        row.columnconfigure(0, weight=1)

        self.iv_entry = ttk.Entry(row, font=("Consolas", 9))
        self.iv_entry.grid(row=0, column=0, sticky="ew", padx=(0, 6))

        ttk.Button(
            row,
            text="GENERATE IV",
            style="Blue.TButton",
            command=self.generate_iv
        ).grid(row=0, column=1)

    # Display Grain register states in read-only text areas.
    def state_section(self, parent):
        frame = ttk.LabelFrame(
            parent,
            text="4  ALGORITHM INTERNAL STATES MONITOR",
            style="Panel.TLabelframe",
            padding=8
        )
        frame.grid(row=2, column=0, sticky="nsew")
        parent.rowconfigure(2, weight=1)

        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)
        frame.rowconfigure(3, weight=1)

        ttk.Label(frame, text="A. States After Loading").grid(row=0, column=0, sticky="w")

        self.loaded_state_box = ScrolledText(
            frame,
            height=4,
            font=("Consolas", 9),
            bg="#111827",
            fg="#f9fafb",
            insertbackground="white"
        )
        self.loaded_state_box.grid(row=1, column=0, sticky="nsew", pady=(2, 8))
        self.readonly(self.loaded_state_box)

        ttk.Label(frame, text="B. States After Initialization").grid(row=2, column=0, sticky="w")

        self.initial_state_box = ScrolledText(
            frame,
            height=4,
            font=("Consolas", 9),
            bg="#111827",
            fg="#f9fafb",
            insertbackground="white"
        )
        self.initial_state_box.grid(row=3, column=0, sticky="nsew", pady=(2, 0))
        self.readonly(self.initial_state_box)

    def workflow_section(self, parent):
        frame = ttk.LabelFrame(
            parent,
            text="3  ENCRYPTION & DECRYPTION WORKFLOWS",
            style="Panel.TLabelframe",
            padding=8
        )
        frame.grid(row=0, column=0, sticky="nsew", pady=(0, 6))
        parent.rowconfigure(0, weight=1)

        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(2, weight=1)

        action_box = ttk.LabelFrame(frame, text="Workflow Actions", padding=6)
        action_box.grid(row=0, column=0, sticky="ew")
        action_box.columnconfigure(0, weight=1)
        action_box.columnconfigure(1, weight=1)

        ttk.Button(
            action_box,
            text="LOAD PLAINTEXT FILE",
            style="Blue.TButton",
            command=self.load_plaintext_file
        ).grid(row=0, column=0, sticky="ew", padx=(0, 4), pady=2)

        ttk.Button(
            action_box,
            text="LOAD .ENC FILE",
            style="Blue.TButton",
            command=self.load_enc_to_input
        ).grid(row=0, column=1, sticky="ew", padx=(4, 0), pady=2)

        mode_row = ttk.Frame(frame)
        mode_row.grid(row=1, column=0, sticky="ew", pady=(6, 4))

        self.input_mode = tk.StringVar(value="text")

        ttk.Label(mode_row, text="Manual Input Mode:").pack(side="left")

        ttk.Radiobutton(
            mode_row,
            text="ASCII/Text",
            variable=self.input_mode,
            value="text"
        ).pack(side="left", padx=6)

        ttk.Radiobutton(
            mode_row,
            text="HEX",
            variable=self.input_mode,
            value="hex"
        ).pack(side="left", padx=6)

        manual_box = ttk.LabelFrame(frame, text="MANUAL INPUT", padding=6)
        manual_box.grid(row=2, column=0, sticky="nsew")
        manual_box.columnconfigure(0, weight=1)
        manual_box.rowconfigure(0, weight=1)

        self.input_box = ScrolledText(
            manual_box,
            height=7,
            font=("Consolas", 9),
            bg="#111827",
            fg="#f9fafb",
            insertbackground="white"
        )
        self.input_box.grid(row=0, column=0, sticky="nsew")

        button_row = ttk.Frame(manual_box)
        button_row.grid(row=1, column=0, sticky="ew", pady=(6, 0))
        button_row.columnconfigure(0, weight=1)
        button_row.columnconfigure(1, weight=1)

        ttk.Button(
            button_row,
            text="ENCRYPT INPUT",
            style="Green.TButton",
            command=self.encrypt_manual
        ).grid(row=0, column=0, sticky="ew", padx=(0, 4))

        ttk.Button(
            button_row,
            text="DECRYPT INPUT",
            style="Red.TButton",
            command=self.decrypt_manual
        ).grid(row=0, column=1, sticky="ew", padx=(4, 0))

    def output_section(self, parent):
        frame = ttk.LabelFrame(
            parent,
            text="5  SELF-CONTAINED OUTPUT & RECOVERED PLAINTEXT",
            style="Panel.TLabelframe",
            padding=8
        )
        frame.grid(row=1, column=0, sticky="nsew")
        parent.rowconfigure(1, weight=1)

        frame.columnconfigure(0, weight=1)
        frame.columnconfigure(1, weight=1)
        frame.rowconfigure(1, weight=1)
        frame.rowconfigure(4, weight=1)

        ttk.Label(frame, text="Self-Contained Output (HEX): VGrain || Ciphertext").grid(
            row=0,
            column=0,
            columnspan=2,
            sticky="w"
        )

        self.cipher_output = ScrolledText(
            frame,
            height=5,
            font=("Consolas", 9),
            bg="#111827",
            fg="#f9fafb",
            insertbackground="white"
        )
        self.cipher_output.grid(row=1, column=0, columnspan=2, sticky="nsew", pady=(2, 5))
        self.readonly(self.cipher_output)

        ttk.Button(
            frame,
            text="SAVE .ENC FILE",
            style="Blue.TButton",
            command=self.save_enc
        ).grid(row=2, column=0, columnspan=2, sticky="ew", pady=(0, 8))

        ttk.Label(frame, text="Recovered Plaintext (ASCII)").grid(row=3, column=0, sticky="w")
        ttk.Label(frame, text="Recovered Plaintext (HEX)").grid(row=3, column=1, sticky="w")

        self.plain_ascii_output = ScrolledText(
            frame,
            height=5,
            font=("Consolas", 9),
            bg="#111827",
            fg="#f9fafb",
            insertbackground="white"
        )
        self.plain_ascii_output.grid(row=4, column=0, sticky="nsew", padx=(0, 4), pady=(2, 5))
        self.readonly(self.plain_ascii_output)

        self.plain_hex_output = ScrolledText(
            frame,
            height=5,
            font=("Consolas", 9),
            bg="#111827",
            fg="#f9fafb",
            insertbackground="white"
        )
        self.plain_hex_output.grid(row=4, column=1, sticky="nsew", padx=(4, 0), pady=(2, 5))
        self.readonly(self.plain_hex_output)

        ttk.Button(
            frame,
            text="SAVE .DEC FILE",
            style="Blue.TButton",
            command=self.save_dec
        ).grid(row=5, column=0, columnspan=2, sticky="ew")

    # Keep generated states and outputs protected from accidental editing.
    def readonly(self, box):
        box.configure(state="disabled")

    def set_box(self, box, text):
        box.configure(state="normal")
        box.delete("1.0", tk.END)
        box.insert(tk.END, text)
        box.configure(state="disabled")

    def clear_box(self, box):
        box.configure(state="normal")
        box.delete("1.0", tk.END)
        box.configure(state="disabled")

    def generate_key(self):
        self.key_entry.delete(0, tk.END)
        self.key_entry.insert(0, generate_secret_key())

    def generate_iv(self):
        self.iv_entry.delete(0, tk.END)
        self.iv_entry.insert(0, secrets.token_hex(12))

    # Clear all inputs, outputs, and cached cryptographic values.
    def reset_all(self):
        self.key_entry.delete(0, tk.END)
        self.iv_entry.delete(0, tk.END)
        self.password_entry.delete(0, tk.END)
        self.ad_entry.delete(0, tk.END)
        self.input_box.delete("1.0", tk.END)

        self.clear_box(self.loaded_state_box)
        self.clear_box(self.initial_state_box)
        self.clear_box(self.cipher_output)
        self.clear_box(self.plain_ascii_output)
        self.clear_box(self.plain_hex_output)

        self.current_iv = ""
        self.current_ciphertext = ""
        self.current_plaintext_hex = ""
        self.current_plaintext_text = ""

    def get_key(self):
        return check_hex(self.key_entry.get(), 32, "Secret Key")

    def get_iv(self):
        return check_hex(self.iv_entry.get(), 24, "IV")

    # Show NFSR/LFSR values before and after Grain initialization.
    def update_states(self, key_hex, iv_hex):
        grain = Grain128AEADv2(key_hex, iv_hex)

        loaded = grain.get_loaded_state()

        grain.initialize()
        initialized = grain.get_initialized_state()

        self.set_box(
            self.loaded_state_box,
            f"NFSR (Hex): {loaded['NFSR']}\nLFSR (Hex): {loaded['LFSR']}"
        )

        self.set_box(
            self.initial_state_box,
            f"NFSR (Hex): {initialized['NFSR']}\nLFSR (Hex): {initialized['LFSR']}"
        )

    # Wrap the Grain key with the entered password and associated data.
    def wrap_save_key(self):
        try:
            key_hex = self.get_key()

            password = self.password_entry.get()
            ad = self.ad_entry.get()
            mode = self.ad_mode.get()

            if not password:
                raise ValueError("Password for wrapping cannot be empty.")

            data = wrap_key(
                secret_key_hex=key_hex,
                password=password,
                associated_data=ad,
                associated_data_mode=mode
            )

            path = filedialog.asksaveasfilename(
                title="Save .key File",
                defaultextension=".key",
                filetypes=[("Key files", "*.key")]
            )

            if not path:
                return

            save_key_file(data, path)
            messagebox.showinfo("Success", ".key file saved successfully.")

        except Exception as e:
            messagebox.showerror("Key Wrap Error", str(e))

    # Load and authenticate a wrapped key using popup credentials.
    def load_unwrap_key(self):
        try:
            path = filedialog.askopenfilename(
                title="Load .key File",
                filetypes=[("Key files", "*.key"), ("All files", "*.*")]
            )

            if not path:
                return

            popup = KeyLoadPopup(self.root)

            if popup.result is None:
                return

            data = load_key_file(path)

            key_hex = unwrap_key(
                data=data,
                password=popup.result["password"],
                associated_data=popup.result["ad"],
                associated_data_mode=popup.result["mode"]
            )

            self.key_entry.delete(0, tk.END)
            self.key_entry.insert(0, key_hex)

            messagebox.showinfo("Success", "Key loaded and authenticated successfully.")

        except Exception as e:
            messagebox.showerror("Key Load Error", str(e))

    # Encrypt manual text or hexadecimal input using the current key and IV.
    def encrypt_manual(self):
        try:
            key_hex = self.get_key()
            iv_hex = self.get_iv()

            user_input = self.input_box.get("1.0", tk.END).strip()

            if not user_input:
                raise ValueError("Plaintext input cannot be empty.")

            if self.input_mode.get() == "text":
                plaintext_hex = text_to_hex(user_input)
            else:
                plaintext_hex = check_hex(user_input, None, "Plaintext Hex")

            grain = Grain128AEADv2(key_hex, iv_hex)

            self.update_states(key_hex, iv_hex)

            ciphertext_hex = grain.encrypt(plaintext_hex)

            self.current_iv = iv_hex
            self.current_ciphertext = ciphertext_hex
            self.current_plaintext_hex = ""
            self.current_plaintext_text = ""

            self.set_box(self.cipher_output, iv_hex + ciphertext_hex)
            self.clear_box(self.plain_ascii_output)
            self.clear_box(self.plain_hex_output)

            messagebox.showinfo("Success", "Encryption completed.")

        except Exception as e:
            messagebox.showerror("Encryption Error", str(e))

    # Decrypt a self-contained IV || Ciphertext hexadecimal input.
    def decrypt_manual(self):
        try:
            key_hex = self.get_key()

            combined = self.input_box.get("1.0", tk.END).strip()
            combined = check_hex(combined, None, "IV || Ciphertext")

            if len(combined) <= 24:
                raise ValueError("Input must be IV || Ciphertext. First 24 hex characters are IV.")

            # The first 24 hex characters are the 96-bit IV.
            iv_hex = combined[:24]
            # The remaining characters are the ciphertext.
            ciphertext_hex = combined[24:]

            grain = Grain128AEADv2(key_hex, iv_hex)

            self.update_states(key_hex, iv_hex)

            plaintext_hex = grain.decrypt(ciphertext_hex)
            plaintext_text = hex_to_text(plaintext_hex)

            self.current_plaintext_hex = plaintext_hex
            self.current_plaintext_text = plaintext_text

            self.set_box(self.plain_ascii_output, plaintext_text)
            self.set_box(self.plain_hex_output, plaintext_hex)

            messagebox.showinfo("Success", "Decryption completed.")

        except Exception as e:
            messagebox.showerror("Decryption Error", str(e))

    # Load a plaintext file as UTF-8 text, or fall back to hexadecimal.
    def load_plaintext_file(self):
        try:
            path = filedialog.askopenfilename(title="Select plaintext file")

            if not path:
                return

            with open(path, "rb") as f:
                data = f.read()

            self.input_box.delete("1.0", tk.END)

            try:
                self.input_box.insert(tk.END, data.decode("utf-8"))
                self.input_mode.set("text")
            except Exception:
                self.input_box.insert(tk.END, data.hex())
                self.input_mode.set("hex")

            messagebox.showinfo("Loaded", "Plaintext file loaded into manual input box.")

        except Exception as e:
            messagebox.showerror("Load File Error", str(e))

    # Load a self-contained .enc file and prepare it for decryption.
    def load_enc_to_input(self):
        try:
            path = filedialog.askopenfilename(
                title="Load .enc File",
                filetypes=[("Encrypted files", "*.enc"), ("All files", "*.*")]
            )

            if not path:
                return

            iv_hex, ciphertext_hex = load_encrypted_file(path)
            combined = iv_hex + ciphertext_hex

            # Put IV || Ciphertext into manual input box
            self.input_box.delete("1.0", tk.END)
            self.input_box.insert(tk.END, combined)
            self.input_mode.set("hex")

            # Also display the extracted IV in the IV box for clarity
            self.iv_entry.delete(0, tk.END)
            self.iv_entry.insert(0, iv_hex)

            # Display the loaded self-contained ciphertext
            self.set_box(self.cipher_output, combined)

            messagebox.showinfo("Loaded", ".enc file loaded. Press DECRYPT INPUT to recover plaintext.")

        except Exception as e:
            messagebox.showerror("Load .enc Error", str(e))

    # Save the current IV and ciphertext in self-contained .enc format.
    def save_enc(self):
        try:
            if not self.current_iv or not self.current_ciphertext:
                raise ValueError("No encrypted output available to save.")

            path = filedialog.asksaveasfilename(
                title="Save .enc File",
                defaultextension=".enc",
                filetypes=[("Encrypted files", "*.enc")]
            )

            if not path:
                return

            save_encrypted_file(self.current_iv, self.current_ciphertext, path)

            messagebox.showinfo("Success", ".enc file saved.")

        except Exception as e:
            messagebox.showerror("Save .enc Error", str(e))

    # Save recovered plaintext bytes to a .dec file.
    def save_dec(self):
        try:
            if not self.current_plaintext_hex:
                raise ValueError("No recovered plaintext available to save.")

            path = filedialog.asksaveasfilename(
                title="Save .dec File",
                defaultextension=".dec",
                filetypes=[("Decrypted files", "*.dec"), ("Text files", "*.txt")]
            )

            if not path:
                return

            save_decrypted_file(bytes.fromhex(self.current_plaintext_hex), path)

            messagebox.showinfo("Success", ".dec file saved.")

        except Exception as e:
            messagebox.showerror("Save .dec Error", str(e))


if __name__ == "__main__":
    root = tk.Tk()
    app = GrainGUI(root)
    root.mainloop()