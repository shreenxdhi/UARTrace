CC     = gcc
TARGET = uartrace
SRC    = uartrace.c
CFLAGS = -Wall -Wextra -g -O2 -std=c11

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f $(TARGET) *.log

# Test without hardware:
#   Terminal A: sudo ./uartrace 127.0.0.1 test.log
#   Terminal B: nc -l 9999 &
#   Terminal C: echo "test" | nc -w1 127.0.0.1 9999

# socat bridge for real hardware:
#   socat TCP-LISTEN:4444,reuseaddr,fork FILE:/dev/ttyUSB0,b115200,raw,echo=0

# Virtual UART for testing (no board needed):
#   socat PTY,link=/tmp/virt0,raw,echo=0 TCP-LISTEN:4444,reuseaddr
