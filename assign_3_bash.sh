#! /bin/sh

make 
make run 

if [ ! -f private.key ] && [ ! -f public.key ]
then
    ./rsa_assign_1 -g
fi


./rsa_assign_1 -i file_logging.log -o en_file_logging.log -k public.key -e
