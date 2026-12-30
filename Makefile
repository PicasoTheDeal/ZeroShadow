# compilers
CXX      := g++
CXXFLAGS := -std=c++17 -Wall -Wextra -Iinclude

# targets
SUPERVISOR := ZeroShadow

# components tracking (C++)
SRCS       := src/elf_parser.cpp src/tracer.cpp src/main.cpp
OBJS       := $(SRCS:.cpp=.o)

# compiles every components in sequence
all: $(SUPERVISOR)

# link the C++ security Core
$(SUPERVISOR): $(OBJS)
	$(CXX) $(CXXFLAGS) $(OBJS) -o $(SUPERVISOR)

# compiles individual module
%.o: %.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

# clean all artifacts
clean:
	rm -f src/*.o $(SUPERVISOR)