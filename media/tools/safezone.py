import sys, os, subprocess
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
import cairocffi as cairo, engine as E
from PIL import Image, ImageDraw, ImageFilter
D='/home/claude/safe'; os.makedirs(D,exist_ok=True)
S=0.78; SW,SH=int(E.W*S)//2*2, int(E.H*S)//2*2; X,Y=88,97
bg=cairo.ImageSurface(cairo.FORMAT_RGB24,E.W,E.H); E.background(cairo.Context(bg)); bg.write_to_png(f'{D}/bg.png')
m=Image.new('L',(SW,SH),0); ImageDraw.Draw(m).rectangle([40,40,SW-41,SH-41],fill=255); m=m.filter(ImageFilter.GaussianBlur(18)); m.save(f'{D}/mask.png')
def conv(src,dst,crf=21):
    tmp=dst[:-4]+'.part.mp4'
    dur=subprocess.run(['ffprobe','-v','error','-show_entries','format=duration','-of','csv=p=0',src],capture_output=True,text=True).stdout.strip()
    subprocess.run(['ffmpeg','-y','-loglevel','error','-i',src,'-framerate','30','-loop','1','-t',dur,'-i',f'{D}/bg.png','-framerate','30','-loop','1','-t',dur,'-i',f'{D}/mask.png',
      '-filter_complex',f'[0:v]scale={SW}:{SH},format=rgba[s];[2:v]format=gray,scale={SW}:{SH}[m];[s][m]alphamerge[a];[1:v][a]overlay={X}:{Y}:shortest=1,format=yuv420p[v]',
      '-map','[v]','-map','0:a?','-c:v','libx264','-preset','veryfast','-crf',str(crf),'-r','30','-c:a','copy','-movflags','+faststart',tmp],check=True)
    os.replace(tmp,dst)
if __name__=='__main__':
    for src in sys.argv[1:]:
        dst=os.path.join(D,os.path.basename(src)); conv(src,dst)
        sz=os.path.getsize(dst)
        if sz>3_700_000: conv(src,dst,24); sz=os.path.getsize(dst)
        print(os.path.basename(dst), sz, flush=True)
