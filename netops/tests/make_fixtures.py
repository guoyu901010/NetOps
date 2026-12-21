from .fixtures_data import write_all

if __name__ == "__main__":
    for path in write_all():
        print(path)
