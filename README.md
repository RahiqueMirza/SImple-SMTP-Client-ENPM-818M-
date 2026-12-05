
# SMTP Client

A simple SMTP email client written in C using GTK 3 for the graphical user interface and OpenSSL for secure communication with Google's Gmail SMTP server.

## Features

- GTK 3 graphical user interface.
- Gmail SMTP authentication using an App Password.
- Secure connection using STARTTLS and TLS encryption.
- Compose emails with a recipient, subject, and multiline message body.
- Send emails directly through Gmail's SMTP server.

## Requirements

- GCC
- GTK 3
- OpenSSL
- pkg-config
- Gmail account with 2-Step Verification and an App Password.

Install dependencies on Kali Linux / Debian:

```bash
sudo apt install build-essential libssl-dev libgtk-3-dev pkg-config
```

## Compilation

Compile using the provided Makefile:

```bash
make
```

To remove the compiled executable:

```bash
make clean
```

## Running

Run the client with your Gmail address and Google App Password:

```bash
./SMTP_Client_ENPM818M <email> <app_password>
```

Example:

```bash
./SMTP_Client_ENPM818M example@gmail.com xxxxxxxxxxxxxxxx
```

## Usage

1. Launch the application using your Gmail credentials.
2. Enter the recipient's email address.
3. Enter the email subject.
4. Write your message in the message field.
5. Click **Send Email**.
6. Check the status message to confirm whether the email was sent successfully.

## SMTP Server Configuration

| Parameter | Value |
|---|---|
| SMTP Server | smtp.gmail.com |
| Port | 587 |
| Security | STARTTLS |
| Authentication | AUTH PLAIN |
