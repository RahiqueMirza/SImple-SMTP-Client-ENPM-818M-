CC = gcc
TARGET = SMTP_Client_ENPM818M
SRC = SMTP_Client_ENPM818M.c

CFLAGS = -Wall -g $(shell pkg-config --cflags gtk+-3.0)
LDFLAGS = -lssl -lcrypto $(shell pkg-config --libs gtk+-3.0)

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) $(SRC) -o $(TARGET) $(LDFLAGS)

clean:
	rm -f $(TARGET)

.PHONY: all clean
