all: logger acmonitor test_aclog rsa_assign_1

logger: logger.c
	gcc -Wall -fPIC -shared -o logger.so logger.c -lcrypto -ldl -lgmp

acmonitor: acmonitor.c 
	gcc acmonitor.c rsa_assign_1_funcs.c -o acmonitor -lgmp

test_aclog: test_aclog.c 
	gcc test_aclog.c -o test_aclog

rsa_assign_1: rsa_assign_1.c
	gcc rsa_assign_1.c rsa_assign_1_funcs.c -o rsa_assign_1 -lgmp

run: logger.so test_aclog
	LD_PRELOAD=./logger.so ./test_aclog

clean:
	rm -rf logger.so
	rm -rf test_aclog
	rm -rf acmonitor
	rm -rf rsa_assign_1
	rm -rf file_0
	rm -rf file_1
	rm -rf file_2
	rm -rf file_3
	rm -rf file_4
	rm -rf file_5
	rm -rf file_6
	rm -rf file_7
	rm -rf file_8
	rm -rf file_9
	rm -rf en_file_logging.log
	rm -rf de_file_logging.log
	rm -rf file_logging.log
	rm -rf public.key
	rm -rf private.key
