"""旧解包入口；唯一实现在根目录data_preprocessing.archives。"""
import sys
from pathlib import Path
PROJECT=Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0,str(PROJECT))
from data_preprocessing.archives import extract_archive, main
if __name__=='__main__':
    main()
