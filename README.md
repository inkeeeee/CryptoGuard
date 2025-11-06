mkdir build
cd build
cmake ..
make

testing:
valgrind --leak-check=full --track-origins=yes ./unit_tests

run:
./CryptoGuard -h  
