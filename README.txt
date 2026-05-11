gcc (Ubuntu 11.3.0-1ubuntu1~22.04) 11.3.0

In order to link rsa_assign_1 code with this project I created a bash script named 
"assign_3_bash.sh". This script uses "make" in order to compile the code for 
the whole project and then uses "make run" to run the code. After that it uses
the program from "rsa_assign_1" in order to generate a public and a private key
and the encrypt "file_logging.log".

In order to perform this step simply use this instruction(sudo is required):

1)sudo bash assign_3_bash.sh

After using this the project files along with an encrypted "file_logging.log" file named 
"en_file_logging.log" will be generated.

In order to print the malicious users(In this case it should be User 20 and User 50).
2)./acmonitor -m 

In order to print how many times the given file has been modified(and who has modified it).
./acmonitor -i <file> 

In this case the you should use for demonstration purposes:
3)./acmonitor -i file_0 

because I was testing the code using file_0

Also when you use ./acmonitor a decrypted "file_logging.log" a file named "de_file_logging.log"
will be generated.

Finally you can use this instructions in order to remove everything except the source code 
files and this README:

4)make clean
