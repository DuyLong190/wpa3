/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package demo;

/**
 *
 * @author DIMON
 */
public class main {
    public static void main(String[] args) {
        // Sử dụng EventQueue để đảm bảo các thao tác GUI được thực hiện đúng thread
        java.awt.EventQueue.invokeLater(new Runnable() {
            public void run() {
                // Khởi tạo và hiển thị APForm
                APForm apForm = new APForm();
                apForm.setVisible(true);
                
                // Khởi tạo và hiển thị ClientForm
                ClientForm clientForm = new ClientForm();
                clientForm.setVisible(true);
            }
        });
    }    
}
