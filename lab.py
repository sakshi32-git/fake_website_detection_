

 import random, time
clocks = {f"Node{i}": time.time() + random.randint(-5, 5) for i in range(1, 5)}
for node, t in clocks.items():
    print(node, "Local Time:", time.ctime(t))
